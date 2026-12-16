// Copyright (c) 2026, NOFire AI
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The directory requests of the FUSE server, and the listings it keeps for
//! them.

use super::*;

/// Listings paged through with fh 0 that the device keeps at once.
pub(super) const FH0_LISTINGS_MAX: usize = 64;

/// An open directory of the guest, with the entries its READDIR pages through.
pub(super) struct DirHandle {
    /// The descriptor that FSYNCDIR syncs, which a slow request in progress can
    /// keep open after the handle is released.
    pub(super) file: Arc<File>,
    /// The entries of the directory, read when the handle was opened.
    entries: Vec<DirEntryInfo>,
}

/// The listing a readdir with fh 0 pages through, with whatever a readahead
/// worker prepared for its entries.
pub(super) struct Fh0Listing {
    entries: Vec<DirEntryInfo>,
    /// Stat and stored guest attribute of `entries[i + 2]`, when the
    /// listing came from [`Readahead`]. Empty otherwise.
    prepared: Vec<(Stat, Option<GuestAttr>)>,
    /// When a worker read `prepared`, on [`host::continuous_time`]. Past the
    /// share's attribute timeout the entries are stat'd afresh.
    pub(super) prepared_at: Option<std::time::Duration>,
}

impl Server {
    /// Drops every prepared listing and the prepared stats of every fh-0
    /// listing, for a request that may change what they describe.
    ///
    /// A listing being paged through keeps its entries, so the offsets the
    /// guest holds stay valid, as they do for a handle's snapshot. Only its
    /// remaining pages are stat'd afresh.
    pub(super) fn drop_prepared(&mut self) {
        self.readahead.invalidate();
        for listing in self.fh0_listings.values_mut() {
            listing.prepared.clear();
            listing.prepared_at = None;
        }
    }

    /// Returns the wait for the listing that a READDIRPLUS of `node` would
    /// take, or `None` when no readahead worker is preparing it.
    ///
    /// `listing` is the request's handle and offset, and `None` for any other
    /// request. Only a request that begins a listing with no handle takes a
    /// wait. A directory the guest bound a socket in has none; see
    /// `fh0_listing_for`.
    pub(super) fn listing_in_flight(
        &self,
        node: u64,
        listing: Option<(u64, u64)>,
    ) -> Option<ListingWait> {
        let (fh, offset) = listing?;
        if fh != 0 || !self.readahead_enabled() {
            return None;
        }
        if offset != 0 && self.fh0_listings.contains_key(&node) {
            return None;
        }
        let dir = self.node_path(node).ok()?;
        if self.has_socket(dir) {
            return None;
        }
        self.readahead.listing_wait(dir)
    }

    /// Returns the listing a directory handle holds, the host entries and
    /// this device's sockets under `path`, sorted, with `.` and `..` in front.
    ///
    /// A readdir with fh 0 uses it too. The guest sends one once OPENDIR has
    /// answered ENOSYS and it has stopped opening directories.
    ///
    /// The walk resolves the directory, so the listing is taken through a
    /// descriptor the cache holds and not through the path. That also leaves
    /// the descriptor cached for the lookups the guest makes against the
    /// entries afterwards.
    fn dir_entries(&mut self, path: &Path) -> Result<Vec<DirEntryInfo>, i32> {
        let relative = self.relative_of_path(path)?;
        let entries = host::read_dir_at(self.dir_fd_owned(&relative)?)?;
        Ok(self.assemble_entries(path, entries))
    }

    /// Completes a directory's host entries into the listing a handle
    /// holds: this device's sockets under it, sorted, `.` and `..` in front.
    ///
    /// Separate from the read so that a readahead worker, which reads the
    /// directory on its own thread, produces the same listing this does.
    fn assemble_entries(&self, path: &Path, mut entries: Vec<DirEntryInfo>) -> Vec<DirEntryInfo> {
        // Sockets this device holds are in no host directory, so they are
        // added here rather than found by `read_dir`. Doing it while the
        // handle is built means the listing is a snapshot like every other
        // entry's, and the pagination below needs to know nothing about them.
        for (socket_path, socket) in &self.sockets {
            if socket_path.parent() != Some(path) {
                continue;
            }
            if let Some(name) = socket_path.file_name() {
                entries.push(DirEntryInfo {
                    name: name.to_owned(),
                    ino: socket.ino,
                    dtype: 0,
                });
            }
        }
        entries.sort_by(|left, right| left.name.as_bytes().cmp(right.name.as_bytes()));
        entries.insert(
            0,
            DirEntryInfo {
                name: OsString::from_vec(b"..".to_vec()),
                ino: 0,
                dtype: 0,
            },
        );
        entries.insert(
            0,
            DirEntryInfo {
                name: OsString::from_vec(b".".to_vec()),
                ino: 0,
                dtype: 0,
            },
        );
        entries
    }

    /// Returns whether READDIRPLUS may serve a prepared listing. A share
    /// with no caching answers every request from the host as it is.
    pub(super) fn readahead_enabled(&self) -> bool {
        self.cache_policy != CachePolicy::None
    }

    /// Returns whether a stat read at `at`, on [`host::continuous_time`], is
    /// still one this share may reply with.
    ///
    /// The reply lets the guest cache it for the share's attribute timeout,
    /// which is as long as a fresh stat would be trusted. A prepared stat
    /// older than that would keep the guest on a size the host moved past,
    /// and the guest takes the attributes of a READDIRPLUS over the ones it
    /// already holds.
    ///
    /// A stat sent just inside the timeout is then cached for another one,
    /// so the guest can hold a prepared stat up to about twice the timeout
    /// old: 10 s on a writable share and 120 s on a read-only one.
    fn prepared_is_fresh(&self, at: std::time::Duration) -> bool {
        host::continuous_time().saturating_sub(at)
            < std::time::Duration::from_secs(self.cache_seconds())
    }

    /// Returns the listing for a readdir with fh 0 that starts a directory.
    ///
    /// A prepared listing is used when the directory has not changed since it
    /// was read. Its stats go with it only while they are fresh; see
    /// [`Self::prepared_is_fresh`].
    fn fh0_listing_for(&mut self, dir: &Path, plus: bool) -> Result<Fh0Listing, i32> {
        // A directory this device holds a socket under is listed the plain
        // way: the prepared entries are host entries in name order, and
        // the socket would have to be merged in.
        if plus && self.readahead_enabled() && !self.has_socket(dir) {
            if let Some(prepared) = self.readahead.take(dir) {
                // `readdir` left the directory's descriptor cached, so this is
                // an fstat and no walk from the root.
                let relative = self.relative_of_path(dir)?;
                let dir_meta = Stat::of_fd(self.dir_fd(&relative)?)?;
                if (dir_meta.ctime(), dir_meta.ctime_nsec()) == prepared.ctime {
                    // The names hold for as long as the change time does. A
                    // stale listing keeps them, which saves reading the
                    // directory again, and its pages stat the entries afresh.
                    let fresh = self.prepared_is_fresh(prepared.read_at);
                    self.readahead.count(fresh);
                    let mut entries = Vec::with_capacity(prepared.entries.len() + 2);
                    let mut attrs = Vec::with_capacity(prepared.entries.len());
                    for name in [b".".as_slice(), b"..".as_slice()] {
                        entries.push(DirEntryInfo {
                            name: OsString::from_vec(name.to_vec()),
                            ino: 0,
                            dtype: 0,
                        });
                    }
                    for entry in prepared.entries {
                        entries.push(entry.info);
                        if fresh {
                            attrs.push((entry.meta, entry.guest));
                        }
                    }
                    return Ok(Fh0Listing {
                        entries,
                        prepared: attrs,
                        prepared_at: fresh.then_some(prepared.read_at),
                    });
                }
            }
            self.readahead.count(false);
        }
        Ok(Fh0Listing {
            entries: self.dir_entries(dir)?,
            prepared: Vec::new(),
            prepared_at: None,
        })
    }

    /// Opens the directory at `path` and returns its handle.
    pub(super) fn insert_dir_handle(&mut self, path: &Path) -> Result<u64, i32> {
        let relative = self.relative_of_path(path)?;
        // A second descriptor, because `fdopendir` takes the one it lists
        // over and this handle keeps its own for FSYNCDIR.
        let file = File::from(self.dir_fd_owned(&relative)?);
        let entries = self.dir_entries(path)?;
        let fh = self.next_handle();
        self.dir_handles.insert(
            fh,
            DirHandle {
                file: Arc::new(file),
                entries,
            },
        );
        self.note_handle_peak();
        Ok(fh)
    }

    pub(super) fn release_dir(&mut self, input: &[u8]) -> Result<Vec<u8>, i32> {
        let fh = get_u64(input, 0).ok_or(EINVAL)?;
        if fh == 0 {
            return Ok(Vec::new());
        }
        self.dir_handles.remove(&fh).ok_or(EBADF)?;
        Ok(Vec::new())
    }

    pub(super) fn readdir(
        &mut self,
        node: u64,
        input: &[u8],
        capacity: usize,
        plus: bool,
    ) -> Result<Vec<u8>, i32> {
        let fh = get_u64(input, 0).ok_or(EINVAL)?;
        let offset = get_u64(input, 8).ok_or(EINVAL)? as usize;
        let requested = get_u32(input, 16).ok_or(EINVAL)? as usize;
        let limit = requested.min(capacity);
        let dir = self.node_path(node)?.to_owned();
        if fh != 0 && !self.dir_handles.contains_key(&fh) {
            return Err(EBADF);
        }
        let parent_path = if dir == self.root {
            self.root.clone()
        } else {
            dir.parent().unwrap_or(&self.root).to_owned()
        };
        // Only the `..` record (index 1) needs the parent, so its stat is
        // taken only by the request whose page starts at or before it. That
        // is also the only index `stat_listed` reads it for, so the pages
        // that skip the stat never ask for what they did not take.
        let parent_meta = if offset <= 1 {
            Some(self.stat_in_export(&parent_path)?)
        } else {
            None
        };
        // A caching share answers OPENDIR with ENOSYS, so the guest stops
        // sending it, and everything the guest does with the entries
        // afterwards, such as a lookup, an open or a create, resolves through
        // the directory's descriptor. Resolving it here caches it where a
        // listing already is, so the first of those requests does not walk the
        // path. Once the directory is cached, this is a hash lookup.
        //
        // It comes after the parent's stat, which resolves another directory:
        // without room in the cache, only the directory resolved last is kept
        // for the rest of the request, and an fh 0 listing below reads this
        // one.
        if let Ok(relative) = dir.strip_prefix(&self.root) {
            let relative = relative.to_owned();
            let _ = self.dir_fd(&relative);
        }
        let parent_node = match &parent_meta {
            Some(meta) if plus => self.node_for(parent_path.clone(), meta),
            Some(meta) => meta.ino(),
            None => 0,
        };

        // No reply can hold more than `limit / min_record_len` entries, so
        // that -- not the whole remaining tail of the directory -- bounds how
        // much of `entries` needs copying out from under the dir handle's
        // borrow. Cloning the full vector (or even the full tail) on every
        // call is what made a paginated listing of a large directory
        // quadratic: this makes each call's copy independent of directory
        // size.
        let min_record = align8((if plus { 128 } else { 0 }) + 24 + 1);
        let max_entries = limit / min_record + 1;
        // fh 0 is never a real handle (they start at 1): the guest has
        // stopped sending OPENDIR, so the listing is read here.
        let mut fh0_len = None;
        let batch: Vec<(usize, DirEntryInfo)> = if fh == 0 {
            let reuse = offset != 0 && self.fh0_listings.contains_key(&node);
            if !reuse {
                let listing = self.fh0_listing_for(&dir, plus)?;
                self.fh0_listings.insert(node, listing);
                self.fh0_finished.remove(&node);
            }
            if let Some(pos) = self.fh0_order.iter().position(|&n| n == node) {
                self.fh0_order.remove(pos);
            }
            self.make_room_for_fh0_listing();
            self.fh0_order.push_back(node);
            fh0_len = self
                .fh0_listings
                .get(&node)
                .map(|listing| listing.entries.len());
            // A prepared stat is served only while it is fresh, whether the
            // page starts the listing or the guest has paged through it for
            // longer than the attribute timeout.
            let stale = self
                .fh0_listings
                .get(&node)
                .and_then(|listing| listing.prepared_at)
                .is_some_and(|at| !self.prepared_is_fresh(at));
            if stale {
                if let Some(listing) = self.fh0_listings.get_mut(&node) {
                    listing.prepared.clear();
                    listing.prepared_at = None;
                }
            }
            self.fh0_listings
                .get(&node)
                .map(|listing| &listing.entries)
                .into_iter()
                .flatten()
                .enumerate()
                .skip(offset)
                .take(max_entries)
                .map(|(idx, entry)| (idx, entry.clone()))
                .collect()
        } else {
            self.dir_handles
                .get(&fh)
                .ok_or(EBADF)?
                .entries
                .iter()
                .enumerate()
                .skip(offset)
                .take(max_entries)
                .map(|(idx, entry)| (idx, entry.clone()))
                .collect()
        };

        // Whatever is stat'd below is stat'd through this, so no name in the
        // listing is resolved as a string. A handle holds the descriptor it
        // opened at OPENDIR, so that one is duplicated; with fh 0 there is no
        // handle and the directory cache holds it instead. Either way this is
        // a dup rather than a second walk to the same place.
        let listing = if plus
            || batch
                .iter()
                .any(|(idx, entry)| *idx <= 1 || entry.dtype == DT_UNKNOWN)
        {
            if fh == 0 {
                let relative = self.relative_of_path(&dir)?;
                Some(self.dir_fd_owned(&relative)?)
            } else {
                let handle = self.dir_handles.get(&fh).ok_or(EBADF)?;
                Some(OwnedFd::from(
                    handle.file.try_clone().map_err(host::guest_errno)?,
                ))
            }
        } else {
            None
        };

        // A walk lists each subdirectory it finds next, in listing order, so
        // their listings are prepared while the guest reads this reply.
        // Workers take the most recent request first, so the first
        // subdirectory is requested last. The worker that prepared this
        // listing requested them too; requesting them again from here puts
        // the guest's position back on top of the workers' stack.
        //
        // Each one is queued with the descriptor this listing came from, and
        // the worker opens the one name there. A worker never resolves a path,
        // so a rename of a directory above cannot send it elsewhere.
        let names_a_subdirectory = batch
            .iter()
            .any(|(idx, entry)| *idx > 1 && entry.dtype == DT_DIR);
        if plus && names_a_subdirectory && self.readahead_enabled() {
            let parent = listing
                .as_ref()
                .and_then(|listing| host::dup_cloexec(listing.as_fd()).ok())
                .map(Arc::new);
            if let Some(parent) = parent {
                for (idx, entry) in batch.iter().rev() {
                    if *idx <= 1 || entry.dtype != DT_DIR {
                        continue;
                    }
                    let Ok(name) = CString::new(entry.name.as_bytes()) else {
                        continue;
                    };
                    self.readahead
                        .request(dir.join(&entry.name), Arc::clone(&parent), name);
                }
            }
        }

        let batch_end = batch.last().map_or(offset, |(idx, _)| idx + 1);
        let mut full = false;
        let mut out = Vec::new();
        for (idx, entry) in batch {
            let path = if idx == 0 {
                dir.clone()
            } else if idx == 1 {
                parent_path.clone()
            } else {
                dir.join(&entry.name)
            };
            let name = entry.name.as_bytes();
            let record_len = align8((if plus { 128 } else { 0 }) + 24 + name.len());
            if out.len() + record_len > limit {
                full = true;
                break;
            }

            if plus {
                // A socket has no host entry behind it, so its attributes
                // come from this device rather than from a stat.
                let socket = if self.sockets.is_empty() {
                    None
                } else {
                    self.sockets.get(&path).copied()
                };
                if let Some(socket) = socket {
                    let entry_node = self.socket_node_id(&path, socket.ino);
                    self.remember_lookup(entry_node);
                    out.extend_from_slice(&attr::socket_entry_out(entry_node, socket));
                    put_u64(&mut out, entry_node);
                    put_u64(&mut out, (idx + 1) as u64);
                    put_u32(&mut out, name.len() as u32);
                    put_u32(&mut out, DT_SOCK);
                    out.extend_from_slice(name);
                    out.resize(align8(out.len()), 0);
                    continue;
                }
                // READDIRPLUS always needs full attributes, so the d_type
                // fast path below does not apply here.
                let prepared = if fh == 0 && idx > 1 {
                    self.fh0_listings
                        .get(&node)
                        .and_then(|listing| listing.prepared.get(idx - 2).copied())
                } else {
                    None
                };
                let meta = match prepared {
                    Some((meta, _)) => meta,
                    None => {
                        match host::stat_listed(
                            listing.as_ref(),
                            idx,
                            &entry.name,
                            parent_meta.as_ref(),
                        ) {
                            Ok(meta) => meta,
                            Err(_) => continue,
                        }
                    }
                };
                let entry_node = if idx == 0 {
                    node
                } else if idx == 1 {
                    parent_node
                } else {
                    self.node_for(path.clone(), &meta)
                };
                if let Some((_, guest)) = prepared {
                    // A value this device wrote since is already cached on
                    // the node and stays.
                    if let Some(n) = self.nodes.get_mut(&entry_node) {
                        if n.guest_attr.is_none() {
                            n.guest_attr = Some(guest);
                        }
                    }
                }
                // Everything but `.` and `..`. The guest kernel returns from
                // `fuse_direntplus_link` before `fuse_iget` for those two
                // names, so it takes no reference and sends no FORGET for
                // them; counting one here is a reference nothing ever gives
                // back, and the node would sit in the table for the life of
                // the device. libfuse's `fill_dir_plus` skips them for the
                // same reason. An explicit LOOKUP of `.` or `..` does go
                // through `fuse_iget` and is still counted, in `lookup`.
                if idx > 1 {
                    self.remember_lookup(entry_node);
                }
                out.extend_from_slice(&self.entry_out(entry_node, &path, &meta));
                put_u64(&mut out, entry_node);
                put_u64(&mut out, (idx + 1) as u64);
                put_u32(&mut out, name.len() as u32);
                put_u32(&mut out, dirent_type(&meta));
            } else {
                // `.`/`..` are this device's own records, so they carry no
                // cached type; every other entry's d_type/ino came for free
                // off the directory at OPENDIR time and needs no stat here.
                let (entry_ino, dtype) = match entry.dtype {
                    cached if cached != 0 && idx > 1 => (entry.ino, cached),
                    // A socket carries no cached `d_type` -- it came from
                    // this device, not from a dirent -- and there is nothing
                    // to stat, so it is answered from the record.
                    _ => match self.sockets.get(&path) {
                        Some(socket) => (socket.ino, DT_SOCK),
                        None => {
                            match host::stat_listed(
                                listing.as_ref(),
                                idx,
                                &entry.name,
                                parent_meta.as_ref(),
                            ) {
                                Ok(meta) => (meta.ino(), dirent_type(&meta)),
                                Err(_) => continue,
                            }
                        }
                    },
                };
                let entry_node = if idx == 0 {
                    node
                } else if idx == 1 {
                    parent_node
                } else {
                    entry_ino
                };
                put_u64(&mut out, entry_node);
                put_u64(&mut out, (idx + 1) as u64);
                put_u32(&mut out, name.len() as u32);
                put_u32(&mut out, dtype);
            }
            out.extend_from_slice(name);
            out.resize(align8(out.len()), 0);
        }
        if fh0_len.is_some_and(|len| !full && batch_end >= len) {
            self.fh0_finished.insert(node);
        }
        Ok(out)
    }

    /// Evicts fh-0 listings until one more fits under [`FH0_LISTINGS_MAX`].
    ///
    /// A listing a page has read to the end goes first, least recently read
    /// first. A listing the guest is still paging through goes only when all
    /// of them are, because the next page would re-read the directory under
    /// offsets that index the evicted listing. A reader that descends into
    /// the subdirectories of one page reads a listing for each before it asks
    /// for the next page, and one page can name more than the cap.
    fn make_room_for_fh0_listing(&mut self) {
        while self.fh0_order.len() >= FH0_LISTINGS_MAX {
            let pos = self
                .fh0_order
                .iter()
                .position(|node| self.fh0_finished.contains(node))
                .unwrap_or(0);
            if let Some(node) = self.fh0_order.remove(pos) {
                self.fh0_listings.remove(&node);
                self.fh0_finished.remove(&node);
            }
        }
    }

    /// Drops the fh-0 listing of `node`, a directory the guest can no longer
    /// read because it is gone or forgotten.
    pub(super) fn drop_fh0_listing(&mut self, node: u64) {
        if self.fh0_listings.remove(&node).is_some() {
            if let Some(pos) = self.fh0_order.iter().position(|&n| n == node) {
                self.fh0_order.remove(pos);
            }
            self.fh0_finished.remove(&node);
        }
    }

    /// Drops any cached descriptor for an absolute path inside the export,
    /// and for everything beneath it.
    ///
    /// Called wherever a mutation makes a path refer to something else, which
    /// is every removal and every rename. Creating is not one of those: a name
    /// that did not exist cannot have been cached.
    fn invalidate_dirs(&mut self, path: &Path) {
        if let Ok(relative) = path.strip_prefix(&self.root) {
            let relative = relative.to_owned();
            self.dirs.forget_subtree(&relative);
        }
    }

    /// Drops any cached descriptor for a path known not to be a directory.
    ///
    /// Only a directory can have cached descriptors beneath it, so only a
    /// directory needs the subtree scan -- and that scan looks at every entry
    /// in the cache, which is the size of a build's directory working set.
    /// Anything else can only be cached under its own name, which a hash
    /// lookup settles. Dropping that name rather than skipping the call keeps
    /// an entry left over from when the path was a directory from outliving
    /// the mutation.
    fn invalidate_dir_entry(&mut self, path: &Path) {
        if let Ok(relative) = path.strip_prefix(&self.root) {
            let relative = relative.to_owned();
            self.dirs.forget(&relative);
        }
    }

    /// Drops what a mutation of `path` invalidates, by what it is.
    pub(super) fn invalidate_dirs_by_type(&mut self, path: &Path, is_dir: bool) {
        if is_dir {
            self.invalidate_dirs(path);
        } else {
            self.invalidate_dir_entry(path);
        }
    }
}

fn dirent_type(meta: &Stat) -> u32 {
    dirent_type_ft_from_mode(meta.file_kind())
}

/// Returns the readdir type byte for a mode's file-kind bits.
///
/// A [`Stat`] carries the mode rather than a type byte, and a listing has to
/// report the same answer whichever of the two it has.
fn dirent_type_ft_from_mode(kind: u32) -> u32 {
    match kind {
        S_IFIFO => DT_FIFO,
        S_IFCHR => DT_CHR,
        S_IFDIR => DT_DIR,
        S_IFBLK => DT_BLK,
        S_IFREG => DT_REG,
        S_IFLNK => DT_LNK,
        S_IFSOCK => DT_SOCK,
        _ => DT_UNKNOWN,
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::super::testing::*;
    use super::*;

    // READDIRPLUS reports `.` and `..` but takes no reference to them.
    //
    // The guest kernel returns from `fuse_direntplus_link` before
    // `fuse_iget` for those two names, so no FORGET ever comes back for
    // them. A count taken here is one the guest can never give back, and
    // since an unlink now leaves a still-referenced node in place, the
    // directory would stay in the table for the life of the device.
    #[test]
    fn readdirplus_does_not_count_dot_and_dotdot() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::create_dir(dir.join("etc/sub")).unwrap();
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let sub = lookup_node(&mut dev, etc, b"sub");
        let etc_lookups = dev.nodes.get(&etc).unwrap().lookups;

        // A caching share answers OPENDIR with ENOSYS, so the kernel reads
        // with fh 0 and this reads the way it now does.
        let mut input = vec![0u8; 24];
        input[16..20].copy_from_slice(&4096u32.to_le_bytes());
        let out = dev.handle_fuse(&request(READDIRPLUS, sub, &input), 4096 + 16);
        assert_eq!(get_u32(&out, 4), Some(0));

        assert_eq!(
            dev.nodes.get(&sub).unwrap().lookups,
            1,
            "`.` must not add a lookup the guest will never forget"
        );
        assert_eq!(
            dev.nodes.get(&etc).unwrap().lookups,
            etc_lookups,
            "`..` must not add one either"
        );

        // The directory goes, then the one LOOKUP the guest really made is
        // given back: nothing is left behind. With `.` counted, the FORGET
        // below cancels that phantom reference instead and the node stays.
        // No RELEASEDIR: the kernel stops sending it along with OPENDIR.
        let out = dev.handle_fuse(&request(RMDIR, etc, b"sub\0"), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let mut forget = Vec::new();
        put_u64(&mut forget, 1);
        dev.handle_fuse(&request(FORGET, sub, &forget), 4096);
        assert!(
            !dev.nodes.contains_key(&sub),
            "a listed-then-removed directory must not outlive the guest's reference to it"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // A handle from OPENDIR lives in `dir_handles` and RELEASEDIR only looks
    // there, so a dup put in the file table by an OPENDIR would be
    // unreleasable and the count would climb to the limit. A guest kernel
    // refuses O_DIRECTORY on a file before sending the request; this is the
    // guard against one that does not.
    //
    // Under `cache=none`, because that is the policy that still answers
    // OPENDIR: a caching share answers ENOSYS and the kernel stops sending it,
    // so there is no handle to hand out in the first place.
    #[test]
    fn opendir_on_an_orphan_hands_out_nothing() {
        let (dir, mut dev, issue, _fh) = orphan_fixture_with_cache(CachePolicy::None);
        let before = dev.open_handle_count();
        assert_eq!(
            i32::from_le_bytes(
                dev.handle_fuse(&request(OPENDIR, issue, &[0u8; 8]), 4096)[4..8]
                    .try_into()
                    .unwrap()
            ),
            -ENOENT
        );
        assert_eq!(
            dev.open_handle_count(),
            before,
            "a refused OPENDIR must not leave a handle behind"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn readdirplus_uses_a_real_directory_handle() {
        // Real handles remain the contract under `cache=none`; a caching
        // share answers OPENDIR with ENOSYS instead.
        let (dir, mut dev) = fixture_with_cache(true, CachePolicy::None);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let opened = dev.handle_fuse(&request(OPENDIR, etc, &[0; 8]), 4096);
        let fh = get_u64(&opened, OUT_HEADER_LEN).unwrap();
        let mut read = vec![0u8; 40];
        read[0..8].copy_from_slice(&fh.to_le_bytes());
        read[16..20].copy_from_slice(&4096u32.to_le_bytes());
        let out = dev.handle_fuse(&request(READDIRPLUS, etc, &read), 8192);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert!(out.len() > OUT_HEADER_LEN + 128 + 24);
        assert_eq!(get_u64(&out, OUT_HEADER_LEN), Some(etc));
        let mut release = vec![0u8; 24];
        release[0..8].copy_from_slice(&fh.to_le_bytes());
        let out = dev.handle_fuse(&request(RELEASEDIR, etc, &release), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let _ = fs::remove_dir_all(dir);
    }

    /// Parses a READDIR(PLUS) payload (the reply past `OUT_HEADER_LEN`) into
    /// (reported ino/node, next offset, d_type, name, plus-mode mode bits).
    fn parse_readdir_entries(payload: &[u8], plus: bool) -> Vec<(u64, u64, u32, String, u32)> {
        let mut entries = Vec::new();
        let mut pos = 0;
        while pos < payload.len() {
            let (node, mode) = if plus {
                let node = get_u64(payload, pos).unwrap();
                let mode = get_u32(payload, pos + 100).unwrap();
                pos += 128;
                (node, mode)
            } else {
                (0, 0)
            };
            let ino = get_u64(payload, pos).unwrap();
            let off = get_u64(payload, pos + 8).unwrap();
            let namelen = get_u32(payload, pos + 16).unwrap() as usize;
            let dtype = get_u32(payload, pos + 20).unwrap();
            let name = String::from_utf8(payload[pos + 24..pos + 24 + namelen].to_vec()).unwrap();
            pos += align8(24 + namelen);
            entries.push((if plus { node } else { ino }, off, dtype, name, mode));
        }
        entries
    }

    fn host_listing(dir: &Path) -> Vec<String> {
        let mut names = vec![".".to_string(), "..".to_string()];
        let mut host: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        host.sort();
        names.extend(host);
        names
    }

    #[test]
    fn readdir_matches_host_directory_names_types_and_order() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::create_dir(dir.join("etc/sub")).unwrap();
        std::os::unix::fs::symlink("issue", dir.join("etc/issue-link")).unwrap();
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        // A caching share answers OPENDIR with ENOSYS; the kernel then reads
        // with fh 0 and never opens or releases directories again.
        let opened = dev.handle_fuse(&request(OPENDIR, etc, &[0; 8]), 4096);
        assert_eq!(get_u32(&opened, 4), Some((-ENOSYS) as u32));
        let fh = 0u64;
        let mut read = vec![0u8; 40];
        read[0..8].copy_from_slice(&fh.to_le_bytes());
        read[16..20].copy_from_slice(&65536u32.to_le_bytes());
        let out = dev.handle_fuse(&request(READDIR, etc, &read), 65536 + OUT_HEADER_LEN);
        let entries = parse_readdir_entries(&out[OUT_HEADER_LEN..], false);
        let names: Vec<String> = entries.iter().map(|(_, _, _, n, _)| n.clone()).collect();
        assert_eq!(names, host_listing(&dir.join("etc")));
        let type_of = |n: &str| entries.iter().find(|e| e.3 == n).unwrap().2;
        assert_eq!(type_of("sub"), 4, "directory");
        assert_eq!(type_of("issue"), 8, "regular file");
        assert_eq!(type_of("issue-link"), 10, "symlink");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn paginated_readdir_yields_each_entry_exactly_once() {
        let (dir, mut dev) = fixture_with_access(true);
        for i in 0..40 {
            fs::write(dir.join("etc").join(format!("f{i:02}")), b"x").unwrap();
        }
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        // A caching share answers OPENDIR with ENOSYS; the kernel then reads
        // with fh 0 and never opens or releases directories again.
        let opened = dev.handle_fuse(&request(OPENDIR, etc, &[0; 8]), 4096);
        assert_eq!(get_u32(&opened, 4), Some((-ENOSYS) as u32));
        let fh = 0u64;

        let mut seen: Vec<String> = Vec::new();
        let mut offset = 0u64;
        let mut rounds = 0;
        loop {
            let mut read = vec![0u8; 40];
            read[0..8].copy_from_slice(&fh.to_le_bytes());
            read[8..16].copy_from_slice(&offset.to_le_bytes());
            // Small enough to force several rounds over 40+2 entries.
            read[16..20].copy_from_slice(&256u32.to_le_bytes());
            let out = dev.handle_fuse(&request(READDIR, etc, &read), 256 + OUT_HEADER_LEN);
            let entries = parse_readdir_entries(&out[OUT_HEADER_LEN..], false);
            if entries.is_empty() {
                break;
            }
            for (_, off, _, name, _) in &entries {
                seen.push(name.clone());
                offset = *off;
            }
            rounds += 1;
            assert!(rounds < 100, "runaway pagination");
        }
        assert!(rounds > 1, "the small max_out should force multiple rounds");
        assert_eq!(seen, host_listing(&dir.join("etc")));
        let _ = fs::remove_dir_all(dir);
    }

    /// Sends a READDIR with fh 0 for one small page of `node` from `offset`.
    fn read_fh0_page(dev: &mut Server, node: u64, offset: u64) {
        let mut read = vec![0u8; 40];
        read[8..16].copy_from_slice(&offset.to_le_bytes());
        read[16..20].copy_from_slice(&256u32.to_le_bytes());
        let out = dev.handle_fuse(&request(READDIR, node, &read), 256 + OUT_HEADER_LEN);
        assert_eq!(get_u32(&out, 4), Some(0));
    }

    /// Removes `name` under `parent` and everything below it the way busybox
    /// `rm -rf` does, and returns the errno of the final RMDIR, 0 on success.
    ///
    /// Each directory is read a 4 KiB page at a time with fh 0. The
    /// directories a page names are emptied and removed before the next page
    /// is asked for, at the offset the last page ended on.
    fn rm_rf(dev: &mut Server, parent: u64, name: &[u8], plus: bool) -> i32 {
        let node = lookup_node(dev, parent, name);
        let opcode = if plus { READDIRPLUS } else { READDIR };
        let mut offset = 0u64;
        loop {
            let mut read = vec![0u8; 40];
            read[8..16].copy_from_slice(&offset.to_le_bytes());
            read[16..20].copy_from_slice(&4096u32.to_le_bytes());
            let out = dev.handle_fuse(&request(opcode, node, &read), 4096 + OUT_HEADER_LEN);
            assert_eq!(get_u32(&out, 4), Some(0));
            let entries = parse_readdir_entries(&out[OUT_HEADER_LEN..], plus);
            let Some(last) = entries.last() else {
                break;
            };
            offset = last.1;
            for (_, _, dtype, entry, _) in &entries {
                if entry == "." || entry == ".." {
                    continue;
                }
                if *dtype == DT_DIR {
                    assert_eq!(rm_rf(dev, node, entry.as_bytes(), plus), 0, "{entry}");
                } else {
                    let mut unlink = entry.as_bytes().to_vec();
                    unlink.push(0);
                    let out = dev.handle_fuse(&request(UNLINK, node, &unlink), 4096);
                    assert_eq!(get_u32(&out, 4), Some(0), "{entry}");
                }
            }
        }
        let mut rmdir = name.to_vec();
        rmdir.push(0);
        let out = dev.handle_fuse(&request(RMDIR, parent, &rmdir), 4096);
        -(get_u32(&out, 4).unwrap() as i32)
    }

    // One 4 KiB READDIR page names about 128 entries, so emptying the
    // subdirectories on the first page reads far more than
    // `FH0_LISTINGS_MAX` listings before the parent's second page. Evicting
    // the parent in between re-reads it without the removed entries, and the
    // offset the guest holds then skips the ones it has not seen yet.
    #[test]
    fn rm_rf_empties_a_directory_wider_than_the_listing_cap() {
        let (dir, mut dev) = fixture_with_access(true);
        for i in 0..200 {
            fs::create_dir_all(dir.join(format!("wide/d{i:03}"))).unwrap();
        }
        assert_eq!(rm_rf(&mut dev, FUSE_ROOT_ID, b"wide", false), 0);
        assert!(!dir.join("wide").exists());
        let _ = fs::remove_dir_all(dir);
    }

    // A walk that deletes nothing frees no listings, so what keeps the
    // parent's is that its reader has not reached the end. The host removes
    // an entry the first page named while the walk is below, as a concurrent
    // writer would; a re-read would then skip the first entry of page two.
    #[test]
    fn walk_keeps_the_listing_it_has_not_finished() {
        let (dir, mut dev) = fixture_with_access(true);
        for i in 0..200 {
            fs::create_dir_all(dir.join(format!("wide/d{i:03}"))).unwrap();
        }
        let wide = lookup_node(&mut dev, FUSE_ROOT_ID, b"wide");
        let page = |dev: &mut Server, node: u64, offset: u64| {
            let mut read = vec![0u8; 40];
            read[8..16].copy_from_slice(&offset.to_le_bytes());
            read[16..20].copy_from_slice(&4096u32.to_le_bytes());
            let out = dev.handle_fuse(&request(READDIR, node, &read), 4096 + OUT_HEADER_LEN);
            parse_readdir_entries(&out[OUT_HEADER_LEN..], false)
        };

        let first = page(&mut dev, wide, 0);
        for (_, _, _, name, _) in first.iter().skip(2) {
            let child = lookup_node(&mut dev, wide, name.as_bytes());
            let mut offset = 0;
            while let Some(last) = page(&mut dev, child, offset).last() {
                offset = last.1;
            }
        }
        fs::remove_dir(dir.join("wide/d000")).unwrap();
        let second = page(&mut dev, wide, first.last().unwrap().1);
        let expected = format!("d{:03}", first.len() - 2);
        assert_eq!(
            second.first().map(|e| e.3.as_str()),
            Some(expected.as_str())
        );
        let _ = fs::remove_dir_all(dir);
    }

    // A directory the guest removed or forgot cannot be read again, so its
    // listing would only take a slot until the cap evicted it.
    #[test]
    fn rmdir_and_forget_drop_the_fh0_listing() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::create_dir(dir.join("gone")).unwrap();
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let gone = lookup_node(&mut dev, FUSE_ROOT_ID, b"gone");
        read_fh0_page(&mut dev, etc, 0);
        read_fh0_page(&mut dev, gone, 0);

        let out = dev.handle_fuse(&request(RMDIR, FUSE_ROOT_ID, b"gone\0"), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert!(!dev.fh0_listings.contains_key(&gone));
        assert!(!dev.fh0_order.contains(&gone));

        dev.handle_fuse(&request(FORGET, etc, &1u64.to_le_bytes()), 4096);
        assert!(!dev.fh0_listings.contains_key(&etc));
        assert!(dev.fh0_order.is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    // The shape that reproduced it live: 40 children, the first 30 holding
    // three subdirectories each, read with READDIRPLUS. A page names about 25
    // entries, and their subtrees alone take more than `FH0_LISTINGS_MAX`
    // listings.
    #[test]
    fn rm_rf_empties_nested_subtrees_bigger_than_the_listing_cap() {
        let (dir, mut dev) = fixture_with_access(true);
        for i in 0..40 {
            let child = dir.join(format!("nest/c{i:02}"));
            fs::create_dir_all(&child).unwrap();
            fs::write(child.join("f"), b"f").unwrap();
            if i < 30 {
                for j in 0..3 {
                    fs::create_dir(child.join(format!("s{j}"))).unwrap();
                }
            }
        }
        assert_eq!(rm_rf(&mut dev, FUSE_ROOT_ID, b"nest", true), 0);
        assert!(!dir.join("nest").exists());
        let _ = fs::remove_dir_all(dir);
    }

    // The listings are keyed by node, and a reset restarts node ids. What the
    // readahead queued and prepared was for the session that walked into it.
    #[test]
    fn reset_drops_the_fh0_listings() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        read_fh0_page(&mut dev, etc, 0);
        assert!(dev.fh0_listings.contains_key(&etc));
        let etc_path = fs::canonicalize(&dir).unwrap().join("etc");
        dev.readahead.prepare_now(&etc_path);

        dev.end_session();
        assert!(dev.fh0_listings.is_empty());
        assert!(dev.fh0_order.is_empty());
        assert!(dev.readahead.take(&etc_path).is_none(), "prepared survived");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn readdirplus_reports_correct_attributes_for_each_type() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::create_dir(dir.join("etc/sub")).unwrap();
        std::os::unix::fs::symlink("issue", dir.join("etc/issue-link")).unwrap();
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        // A caching share answers OPENDIR with ENOSYS; the kernel then reads
        // with fh 0 and never opens or releases directories again.
        let opened = dev.handle_fuse(&request(OPENDIR, etc, &[0; 8]), 4096);
        assert_eq!(get_u32(&opened, 4), Some((-ENOSYS) as u32));
        let fh = 0u64;
        let mut read = vec![0u8; 40];
        read[0..8].copy_from_slice(&fh.to_le_bytes());
        read[16..20].copy_from_slice(&65536u32.to_le_bytes());
        let out = dev.handle_fuse(&request(READDIRPLUS, etc, &read), 65536 + OUT_HEADER_LEN);
        let entries = parse_readdir_entries(&out[OUT_HEADER_LEN..], true);
        let find = |n: &str| entries.iter().find(|e| e.3 == n).unwrap().clone();

        let (_, _, dtype, _, mode) = find("sub");
        assert_eq!(dtype, 4);
        assert_eq!(mode & S_IFMT, libc::S_IFDIR as u32);

        let (_, _, dtype, _, mode) = find("issue");
        assert_eq!(dtype, 8);
        assert_eq!(mode & S_IFMT, S_IFREG);

        let (_, _, dtype, _, mode) = find("issue-link");
        assert_eq!(dtype, 10);
        assert_eq!(mode & S_IFMT, libc::S_IFLNK as u32);
        let _ = fs::remove_dir_all(dir);
    }

    // With fh 0 there is no handle to gate on and READDIR takes no stat of
    // the node, so the ENOTDIR for a file comes from opening the listing.
    #[test]
    fn readdir_on_a_file_is_refused() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        let mut readdir = vec![0u8; 40];
        readdir[16..20].copy_from_slice(&4096u32.to_le_bytes());
        let out = dev.handle_fuse(&request(READDIR, issue, &readdir), 8192);
        assert_eq!(get_u32(&out, 4), Some((-ENOTDIR) as u32));
        let _ = fs::remove_dir_all(dir);
    }

    // A plain READDIR reports the type the host already told us, for every
    // kind it has a byte for. A guest that lists /dev otherwise pays a stat
    // for each device node in it.
    #[test]
    fn readdir_reports_the_types_a_dirent_already_carries() {
        let (dir, mut dev) = fixture_with_access(true);
        let path = dir.join("etc/fifo");
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: a NUL-terminated path this test owns.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);

        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        // A caching share answers OPENDIR with ENOSYS; the kernel then reads
        // with fh 0 and never opens or releases directories again.
        let out = dev.handle_fuse(&request(OPENDIR, etc, &[0u8; 8]), 4096);
        assert_eq!(get_u32(&out, 4), Some((-ENOSYS) as u32));
        let fh = 0u64;

        let mut readdir = vec![0u8; 40];
        readdir[0..8].copy_from_slice(&fh.to_le_bytes());
        readdir[16..20].copy_from_slice(&4096u32.to_le_bytes());
        let out = dev.handle_fuse(&request(READDIR, etc, &readdir), 8192);
        assert_eq!(get_u32(&out, 4), Some(0));

        // fuse_dirent: ino(8) off(8) namelen(4) type(4) name.
        let mut pos = OUT_HEADER_LEN;
        let mut fifo_type = None;
        while pos + 24 <= out.len() {
            let namelen = get_u32(&out, pos + 16).unwrap() as usize;
            let dtype = get_u32(&out, pos + 20).unwrap();
            let name = &out[pos + 24..pos + 24 + namelen];
            if name == b"fifo" {
                fifo_type = Some(dtype);
            }
            pos += align8(24 + namelen);
        }
        assert_eq!(fifo_type, Some(DT_FIFO), "the FIFO's type byte");

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn opendir_below_a_swapped_directory_lists_nothing_outside() {
        let (dir, mut dev) = fixture_with_access(true);
        let outside = outside_path("listing");
        fs::create_dir_all(outside.join("sub")).unwrap();
        fs::write(outside.join("sub/witness"), b"x").unwrap();

        fs::create_dir_all(dir.join("d/sub")).unwrap();
        let d = lookup_node(&mut dev, FUSE_ROOT_ID, b"d");
        let sub = lookup_node(&mut dev, d, b"sub");

        fs::remove_dir_all(dir.join("d")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("d")).unwrap();
        assert!(
            dir.join("d/sub/witness").exists(),
            "the host path this test aims at does not resolve, so a refusal \
             below would prove nothing"
        );

        let out = dev.handle_fuse(&request(OPENDIR, sub, &[0u8; 8]), 4096);
        let status = i32::from_le_bytes(out[4..8].try_into().unwrap());
        assert_ne!(status, 0, "OPENDIR opened a directory outside the export");
        if status == 0 {
            let fh = get_u64(&out, OUT_HEADER_LEN).unwrap();
            let mut readdir = vec![0u8; 40];
            readdir[0..8].copy_from_slice(&fh.to_le_bytes());
            readdir[16..20].copy_from_slice(&4096u32.to_le_bytes());
            let out = dev.handle_fuse(&request(READDIR, sub, &readdir), 8192);
            assert!(
                !out.windows(7).any(|w| w == b"witness"),
                "READDIR listed a host directory outside the export"
            );
        }

        let _ = fs::remove_file(dir.join("d"));
        let _ = fs::remove_dir_all(&outside);
        let _ = fs::remove_dir_all(dir);
    }
}
