#import "hooks.h"

static int (*orig_stat)(const char *, struct stat *) = NULL;
static int (*orig_lstat)(const char *, struct stat *) = NULL;
static int (*orig_fstat)(int, struct stat *) = NULL;
static int (*orig_statfs)(const char *, struct statfs *) = NULL;
static int (*orig_getfsstat)(struct statfs *, int, int) = NULL;
static int (*orig_getmntinfo)(struct statfs **, int) = NULL;
static int (*orig_access)(const char *, int) = NULL;
static int (*orig_open)(const char *, int, ...) = NULL;
static int (*orig_openat)(int, const char *, int, ...) = NULL;
static int (*orig_faccessat)(int, const char *, int, int) = NULL;
static int (*orig_fstatat)(int, const char *, struct stat *, int) = NULL;
static int (*orig_statvfs)(const char *, struct statvfs *) = NULL;
static int (*orig_fstatvfs)(int, struct statvfs *) = NULL;
static int (*orig_getattrlist)(const char *, struct attrlist *, void *, size_t, unsigned long) = NULL;
static int (*orig_mkdir)(const char *, mode_t) = NULL;
static int (*orig_rmdir)(const char *) = NULL;
static int (*orig_unlink)(const char *) = NULL;
static int (*orig_unlinkat)(int, const char *, int) = NULL;
static int (*orig_rename)(const char *, const char *) = NULL;
static int (*orig_chmod)(const char *, mode_t) = NULL;
static int (*orig_chown)(const char *, uid_t, gid_t) = NULL;
static int (*orig_link)(const char *, const char *) = NULL;
static int (*orig_symlink)(const char *, const char *) = NULL;
static int (*orig_readlink)(const char *, char *, size_t) = NULL;
static int (*orig_readlinkat)(int, const char *, char *, size_t) = NULL;
static int (*orig_truncate)(const char *, off_t) = NULL;
static int (*orig_ftruncate)(int, off_t) = NULL;
static int (*orig_creat)(const char *, mode_t) = NULL;
static int (*orig_chdir)(const char *) = NULL;
static int (*orig_fchdir)(int) = NULL;
static int (*orig_pathconf)(const char *, int) = NULL;
static int (*orig_fpathconf)(int, int) = NULL;
static int (*orig_utimes)(const char *, const struct timeval [2]) = NULL;
static int (*orig_futimes)(int, const struct timeval [2]) = NULL;
static int (*orig_fcntl)(int, int, ...) = NULL;
static int (*orig_mount)(const char *, const char *, int, void *) = NULL;
static FILE* (*orig_fopen)(const char *, const char *) = NULL;
static FILE* (*orig_freopen)(const char *, const char *, FILE *) = NULL;
static FILE *(*orig___opendir2)(const char *, size_t) = NULL;
static struct dirent *(*orig_readdir)(DIR*) = NULL;
static int (*orig_readdir_r)(DIR *dirp, struct dirent *entry, struct dirent **oresult) = NULL;
static char *(*orig_realpath)(const char *, char *) = NULL;

static BOOL is_path_restricted(const char* path) {
    if(!path) return NO;
    NSString* nsPath = @(path);
    return [_andromeda isPathRestricted:nsPath];
}

static BOOL should_block(const char* path) {
    if(!path) return NO;
    if(path[0] != '/') return NO;
    if(strstr(path, "..") != NULL) return NO;
    return is_path_restricted(path);
}

static int hooked_stat(const char* path, struct stat* buf) {
    if(!orig_stat) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_stat(path, buf);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        if(buf) memset(buf, 0, sizeof(struct stat));
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_stat(path, buf);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_lstat(const char* path, struct stat* buf) {
    if(!orig_lstat) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_lstat(path, buf);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        if(buf) memset(buf, 0, sizeof(struct stat));
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_lstat(path, buf);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_fstat(int fd, struct stat* buf) {
    if(!orig_fstat) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_fstat(fd, buf);
    g_andromeda_depth++;
    int r;
    char pathname[PATH_MAX];
    if(fd != fileno(stderr) && fd != fileno(stdout) && fd != fileno(stdin)
       && orig_fcntl && orig_fcntl(fd, F_GETPATH, pathname) != -1 && should_block(pathname)) {
        if(buf) memset(buf, 0, sizeof(struct stat));
        errno = EBADF;
        r = -1;
    } else {
        r = orig_fstat(fd, buf);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_statvfs(const char* path, struct statvfs* buf) {
    if(!orig_statvfs) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_statvfs(path, buf);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        if(buf) memset(buf, 0, sizeof(struct statvfs));
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_statvfs(path, buf);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_fstatvfs(int fd, struct statvfs* buf) {
    if(!orig_fstatvfs) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_fstatvfs(fd, buf);
    g_andromeda_depth++;
    int r;
    char pathname[PATH_MAX];
    if(fd != fileno(stderr) && fd != fileno(stdout) && fd != fileno(stdin)
       && orig_fcntl && orig_fcntl(fd, F_GETPATH, pathname) != -1 && should_block(pathname)) {
        if(buf) memset(buf, 0, sizeof(struct statvfs));
        errno = EBADF;
        r = -1;
    } else {
        r = orig_fstatvfs(fd, buf);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_statfs(const char* path, struct statfs* buf) {
    if(!orig_statfs) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_statfs(path, buf);
    g_andromeda_depth++;
    if(path && should_block(path)) {
        errno = ENOENT;
        g_andromeda_depth--;
        return -1;
    }
    int result = orig_statfs(path, buf);
    if(result == 0 && buf) {
        if(should_block(buf->f_mntfromname)) {
            strcpy(buf->f_mntfromname, "/dev/disk1s1");
        }
        if(should_block(buf->f_mntonname)) {
            strcpy(buf->f_mntonname, "/");
        }
        if(strcmp(buf->f_mntonname, "/") == 0) {
            buf->f_flags |= MNT_RDONLY | MNT_ROOTFS | MNT_SNAPSHOT;
        }
    }
    g_andromeda_depth--;
    return result;
}

static int hooked_getfsstat(struct statfs* buf, int bufsize, int flags) {
    if(!orig_getfsstat) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_getfsstat(buf, bufsize, flags);
    g_andromeda_depth++;
    int result = orig_getfsstat(buf, bufsize, flags);
    if(result != -1 && buf) {
        struct statfs* ptr = buf;
        struct statfs* end = buf + result;
        while(ptr < end) {
            if(should_block(ptr->f_mntonname)) {
                strcpy(ptr->f_mntonname, "/");
            }
            if(strcmp(ptr->f_mntonname, "/") == 0) {
                ptr->f_flags |= MNT_RDONLY | MNT_ROOTFS | MNT_SNAPSHOT;
                break;
            }
            ptr++;
        }
    }
    g_andromeda_depth--;
    return result;
}

static int hooked_getmntinfo(struct statfs** mntbufp, int flags) {
    if(!orig_getmntinfo) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_getmntinfo(mntbufp, flags);
    g_andromeda_depth++;
    int result = orig_getmntinfo(mntbufp, flags);
    if(result > 0) {
        struct statfs** ptr = mntbufp;
        struct statfs** end = mntbufp + result;
        while(ptr < end) {
            if(should_block((*ptr)->f_mntonname)) {
                strcpy((*ptr)->f_mntonname, "/");
            }
            if(strcmp((*ptr)->f_mntonname, "/") == 0) {
                (*ptr)->f_flags |= MNT_RDONLY | MNT_ROOTFS | MNT_SNAPSHOT;
                break;
            }
            ptr++;
        }
    }
    g_andromeda_depth--;
    return result;
}

static int hooked_access(const char* path, int mode) {
    if(!orig_access) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_access(path, mode);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_access(path, mode);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_open(const char* path, int flags, ...) {
    if(!orig_open) { errno = ENOSYS; return -1; }
    mode_t mode = 0;
    if(flags & O_CREAT) {
        va_list args;
        va_start(args, flags);
        mode = (mode_t)va_arg(args, int);
        va_end(args);
    }
    if(g_andromeda_depth) return orig_open(path, flags, mode);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_open(path, flags, mode);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_openat(int dirfd, const char* path, int flags, ...) {
    if(!orig_openat) { errno = ENOSYS; return -1; }
    mode_t mode = 0;
    if(flags & O_CREAT) {
        va_list args;
        va_start(args, flags);
        mode = (mode_t)va_arg(args, int);
        va_end(args);
    }
    if(g_andromeda_depth) return orig_openat(dirfd, path, flags, mode);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_openat(dirfd, path, flags, mode);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_faccessat(int dirfd, const char* path, int mode, int flags) {
    if(!orig_faccessat) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_faccessat(dirfd, path, mode, flags);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_faccessat(dirfd, path, mode, flags);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_fstatat(int dirfd, const char* path, struct stat* buf, int flags) {
    if(!orig_fstatat) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_fstatat(dirfd, path, buf, flags);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        if(buf) memset(buf, 0, sizeof(struct stat));
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_fstatat(dirfd, path, buf, flags);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_getattrlist(const char* path, struct attrlist* attrList, void* attrBuf, size_t attrBufSize, unsigned long options) {
    if(!orig_getattrlist) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_getattrlist(path, attrList, attrBuf, attrBufSize, options);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_getattrlist(path, attrList, attrBuf, attrBufSize, options);
    }
    g_andromeda_depth--;
    return r;
}

static FILE* hooked_fopen(const char* path, const char* mode) {
    if(!orig_fopen) { errno = ENOSYS; return NULL; }
    if(g_andromeda_depth) return orig_fopen(path, mode);
    g_andromeda_depth++;
    FILE* r;
    if(path && should_block(path)) {
        errno = ENOENT;
        r = NULL;
    } else {
        r = orig_fopen(path, mode);
    }
    g_andromeda_depth--;
    return r;
}

static FILE* hooked_freopen(const char* path, const char* mode, FILE* stream) {
    if(!orig_freopen) { errno = ENOSYS; return NULL; }
    if(g_andromeda_depth) return orig_freopen(path, mode, stream);
    g_andromeda_depth++;
    FILE* r;
    if(path && should_block(path)) {
        errno = ENOENT;
        r = NULL;
    } else {
        r = orig_freopen(path, mode, stream);
    }
    g_andromeda_depth--;
    return r;
}

static FILE* hooked___opendir2(const char* path, size_t bufsize) {
    if(!orig___opendir2) { errno = ENOSYS; return NULL; }
    if(g_andromeda_depth) return orig___opendir2(path, bufsize);
    g_andromeda_depth++;
    FILE* r;
    if(path && should_block(path)) {
        errno = ENOENT;
        r = NULL;
    } else {
        r = orig___opendir2(path, bufsize);
    }
    g_andromeda_depth--;
    return r;
}

static struct dirent* hooked_readdir(DIR* dirp) {
    if(!orig_readdir) { errno = ENOSYS; return NULL; }
    if(g_andromeda_depth) return orig_readdir(dirp);
    g_andromeda_depth++;
    struct dirent* entry;
    struct dirent* ret = NULL;
    while((entry = orig_readdir(dirp)) != NULL) {
        if(entry->d_name[0] == '.') {
            if(entry->d_name[1] == '\0') { ret = entry; break; }
            if(entry->d_name[1] == '.' && entry->d_name[2] == '\0') { ret = entry; break; }
        }
        if([_andromeda isPathJailbreakRelated:@(entry->d_name)]) {
            continue;
        }
        ret = entry;
        break;
    }
    g_andromeda_depth--;
    return ret;
}

static int hooked_readdir_r(DIR* dirp, struct dirent* entry, struct dirent** oresult) {
    if(!orig_readdir_r) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_readdir_r(dirp, entry, oresult);
    g_andromeda_depth++;
    int result;
    do {
        result = orig_readdir_r(dirp, entry, oresult);
        if(result != 0 || !*oresult) break;
        if((*oresult)->d_name[0] == '.') {
            if((*oresult)->d_name[1] == '\0') break;
            if((*oresult)->d_name[1] == '.' && (*oresult)->d_name[2] == '\0') break;
        }
    } while([_andromeda isPathJailbreakRelated:@((*oresult)->d_name)]);
    g_andromeda_depth--;
    return result;
}

static char* hooked_realpath(const char* path, char* resolved_path) {
    if(!orig_realpath) { errno = ENOSYS; return NULL; }
    if(g_andromeda_depth) return orig_realpath(path, resolved_path);
    g_andromeda_depth++;
    char* result = orig_realpath(path, resolved_path);
    if(result && should_block(path)) {
        errno = ENOENT;
        result = NULL;
    }
    g_andromeda_depth--;
    return result;
}

static int hooked_fcntl(int fd, int cmd, ...) {
    if(!orig_fcntl) { errno = ENOSYS; return -1; }
    va_list args;
    va_start(args, cmd);
    void* arg = va_arg(args, void*);
    va_end(args);
    if(g_andromeda_depth) return orig_fcntl(fd, cmd, arg);
    g_andromeda_depth++;
    int r;
    if(cmd == F_GETPATH && arg) {
        char* pathBuf = (char*)arg;
        r = orig_fcntl(fd, cmd, arg);
        if(r == 0 && should_block(pathBuf)) {
            memset(pathBuf, 0, PATH_MAX);
            strncpy(pathBuf, "/private/var/mobile", PATH_MAX - 1);
        }
    } else {
        r = orig_fcntl(fd, cmd, arg);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_mount(const char* type, const char* dir, int flags, void* data) {
    if(!orig_mount) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_mount(type, dir, flags, data);
    g_andromeda_depth++;
    int r;
    if(dir && should_block(dir)) {
        errno = EPERM;
        r = -1;
    } else {
        r = orig_mount(type, dir, flags, data);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_truncate(const char* path, off_t length) {
    if(!orig_truncate) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_truncate(path, length);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_truncate(path, length);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_ftruncate(int fd, off_t length) {
    if(!orig_ftruncate) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_ftruncate(fd, length);
    g_andromeda_depth++;
    int r;
    char pathname[PATH_MAX];
    if(fd != fileno(stderr) && fd != fileno(stdout) && fd != fileno(stdin)
       && orig_fcntl && orig_fcntl(fd, F_GETPATH, pathname) != -1 && should_block(pathname)) {
        errno = EBADF;
        r = -1;
    } else {
        r = orig_ftruncate(fd, length);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_unlink(const char* path) {
    if(!orig_unlink) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_unlink(path);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_unlink(path);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_unlinkat(int dirfd, const char* path, int flags) {
    if(!orig_unlinkat) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_unlinkat(dirfd, path, flags);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_unlinkat(dirfd, path, flags);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_rename(const char* oldpath, const char* newpath) {
    if(!orig_rename) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_rename(oldpath, newpath);
    g_andromeda_depth++;
    int r;
    if((oldpath && should_block(oldpath)) || (newpath && should_block(newpath))) {
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_rename(oldpath, newpath);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_chmod(const char* path, mode_t mode) {
    if(!orig_chmod) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_chmod(path, mode);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_chmod(path, mode);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_chown(const char* path, uid_t uid, gid_t gid) {
    if(!orig_chown) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_chown(path, uid, gid);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_chown(path, uid, gid);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_link(const char* path1, const char* path2) {
    if(!orig_link) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_link(path1, path2);
    g_andromeda_depth++;
    int r;
    if((path1 && should_block(path1)) || (path2 && should_block(path2))) {
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_link(path1, path2);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_symlink(const char* path1, const char* path2) {
    if(!orig_symlink) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_symlink(path1, path2);
    g_andromeda_depth++;
    int r;
    if((path1 && should_block(path1)) || (path2 && should_block(path2))) {
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_symlink(path1, path2);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_readlink(const char* path, char* buf, size_t bufsize) {
    if(!orig_readlink) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_readlink(path, buf, bufsize);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_readlink(path, buf, bufsize);
        if(r > 0 && buf) {
            buf[r] = '\0';
            if(should_block(buf)) {
                errno = ENOENT;
                r = -1;
            }
        }
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_readlinkat(int dirfd, const char* path, char* buf, size_t bufsize) {
    if(!orig_readlinkat) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_readlinkat(dirfd, path, buf, bufsize);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_readlinkat(dirfd, path, buf, bufsize);
        if(r > 0 && buf) {
            buf[r] = '\0';
            if(should_block(buf)) {
                errno = ENOENT;
                r = -1;
            }
        }
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_mkdir(const char* path, mode_t mode) {
    if(!orig_mkdir) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_mkdir(path, mode);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        errno = EPERM;
        r = -1;
    } else {
        r = orig_mkdir(path, mode);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_rmdir(const char* path) {
    if(!orig_rmdir) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_rmdir(path);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_rmdir(path);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_creat(const char* path, mode_t mode) {
    if(!orig_creat) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_creat(path, mode);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_creat(path, mode);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_chdir(const char* path) {
    if(!orig_chdir) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_chdir(path);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_chdir(path);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_fchdir(int fd) {
    if(!orig_fchdir) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_fchdir(fd);
    g_andromeda_depth++;
    int r;
    char pathname[PATH_MAX];
    if(fd != fileno(stderr) && fd != fileno(stdout) && fd != fileno(stdin)
       && orig_fcntl && orig_fcntl(fd, F_GETPATH, pathname) != -1 && should_block(pathname)) {
        errno = EBADF;
        r = -1;
    } else {
        r = orig_fchdir(fd);
    }
    g_andromeda_depth--;
    return r;
}

static long hooked_pathconf(const char* path, int name) {
    if(!orig_pathconf) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_pathconf(path, name);
    g_andromeda_depth++;
    long r;
    if(path && should_block(path)) {
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_pathconf(path, name);
    }
    g_andromeda_depth--;
    return r;
}

static long hooked_fpathconf(int fd, int name) {
    if(!orig_fpathconf) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_fpathconf(fd, name);
    g_andromeda_depth++;
    long r;
    char pathname[PATH_MAX];
    if(fd != fileno(stderr) && fd != fileno(stdout) && fd != fileno(stdin)
       && orig_fcntl && orig_fcntl(fd, F_GETPATH, pathname) != -1 && should_block(pathname)) {
        errno = EBADF;
        r = -1;
    } else {
        r = orig_fpathconf(fd, name);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_utimes(const char* path, const struct timeval times[2]) {
    if(!orig_utimes) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_utimes(path, times);
    g_andromeda_depth++;
    int r;
    if(path && should_block(path)) {
        errno = ENOENT;
        r = -1;
    } else {
        r = orig_utimes(path, times);
    }
    g_andromeda_depth--;
    return r;
}

static int hooked_futimes(int fd, const struct timeval times[2]) {
    if(!orig_futimes) { errno = ENOSYS; return -1; }
    if(g_andromeda_depth) return orig_futimes(fd, times);
    g_andromeda_depth++;
    int r;
    char pathname[PATH_MAX];
    if(fd != fileno(stderr) && fd != fileno(stdout) && fd != fileno(stdin)
       && orig_fcntl && orig_fcntl(fd, F_GETPATH, pathname) != -1 && should_block(pathname)) {
        errno = EBADF;
        r = -1;
    } else {
        r = orig_futimes(fd, times);
    }
    g_andromeda_depth--;
    return r;
}

void andromeda_hook_Filesystem(void) {
    @try {
    HOOK(stat, hooked_stat, orig_stat);
    HOOK(lstat, hooked_lstat, orig_lstat);
    HOOK(fstat, hooked_fstat, orig_fstat);
    HOOK(statvfs, hooked_statvfs, orig_statvfs);
    HOOK(fstatvfs, hooked_fstatvfs, orig_fstatvfs);
    HOOK(statfs, hooked_statfs, orig_statfs);
    HOOK(access, hooked_access, orig_access);
    HOOK(open, hooked_open, orig_open);
    HOOK(openat, hooked_openat, orig_openat);
    HOOK(faccessat, hooked_faccessat, orig_faccessat);
    HOOK(fstatat, hooked_fstatat, orig_fstatat);
    HOOK(getattrlist, hooked_getattrlist, orig_getattrlist);
    HOOK(fopen, hooked_fopen, orig_fopen);
    HOOK(freopen, hooked_freopen, orig_freopen);
    HOOK(readdir, hooked_readdir, orig_readdir);
    HOOK(readdir_r, hooked_readdir_r, orig_readdir_r);
    HOOK(fcntl, hooked_fcntl, orig_fcntl);
    HOOK(mount, hooked_mount, orig_mount);
    HOOK(truncate, hooked_truncate, orig_truncate);
    HOOK(ftruncate, hooked_ftruncate, orig_ftruncate);
    HOOK(unlink, hooked_unlink, orig_unlink);
    HOOK(unlinkat, hooked_unlinkat, orig_unlinkat);
    HOOK(rename, hooked_rename, orig_rename);
    HOOK(chmod, hooked_chmod, orig_chmod);
    HOOK(chown, hooked_chown, orig_chown);
    HOOK(link, hooked_link, orig_link);
    HOOK(symlink, hooked_symlink, orig_symlink);
    HOOK(readlink, hooked_readlink, orig_readlink);
    HOOK(readlinkat, hooked_readlinkat, orig_readlinkat);
    HOOK(mkdir, hooked_mkdir, orig_mkdir);
    HOOK(rmdir, hooked_rmdir, orig_rmdir);
    HOOK(creat, hooked_creat, orig_creat);
    HOOK(chdir, hooked_chdir, orig_chdir);
    HOOK(fchdir, hooked_fchdir, orig_fchdir);
    HOOK(pathconf, hooked_pathconf, orig_pathconf);
    HOOK(fpathconf, hooked_fpathconf, orig_fpathconf);
    HOOK(utimes, hooked_utimes, orig_utimes);
    HOOK(futimes, hooked_futimes, orig_futimes);
    void* sym_getfsstat = dlsym(RTLD_DEFAULT, "getfsstat");
    if(sym_getfsstat && !orig_getfsstat) {
        MSHookFunction(sym_getfsstat, (void*)hooked_getfsstat, (void**)&orig_getfsstat);
    }
    void* sym_getmntinfo = dlsym(RTLD_DEFAULT, "getmntinfo");
    if(sym_getmntinfo && !orig_getmntinfo) {
        MSHookFunction(sym_getmntinfo, (void*)hooked_getmntinfo, (void**)&orig_getmntinfo);
    }
    void* sym_realpath = dlsym(RTLD_DEFAULT, "realpath");
    if(sym_realpath && !orig_realpath) {
        MSHookFunction(sym_realpath, (void*)hooked_realpath, (void**)&orig_realpath);
    }
    void* sym_opendir2 = dlsym(RTLD_DEFAULT, "__opendir2");
    if(sym_opendir2 && !orig___opendir2) {
        MSHookFunction(sym_opendir2, (void*)hooked___opendir2, (void**)&orig___opendir2);
    }
    } @catch(NSException *e) { DLog(@"Filesystem hooks failed: %@", e); }
}

%hook NSFileManager

- (BOOL)fileExistsAtPath:(NSString*)path {
    if(path && [_andromeda isPathRestricted:path]) return NO;
    return %orig;
}

- (BOOL)fileExistsAtPath:(NSString*)path isDirectory:(BOOL*)isDirectory {
    if(path && [_andromeda isPathRestricted:path]) {
        if(isDirectory) *isDirectory = NO;
        return NO;
    }
    return %orig;
}

- (NSArray*)contentsOfDirectoryAtPath:(NSString*)path error:(NSError**)error {
    if(path && [_andromeda isPathRestricted:path]) {
        if(error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileReadNoPermissionError userInfo:nil];
        return @[];
    }
    NSArray* contents = %orig;
    if(!contents) return contents;
    NSMutableArray* filtered = [NSMutableArray arrayWithCapacity:contents.count];
    for(NSString* item in contents) {
        if(![_andromeda isPathJailbreakRelated:item]) {
            [filtered addObject:item];
        }
    }
    return [filtered copy];
}

- (NSArray*)subpathsOfDirectoryAtPath:(NSString*)path error:(NSError**)error {
    if(path && [_andromeda isPathRestricted:path]) {
        if(error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileReadNoPermissionError userInfo:nil];
        return @[];
    }
    NSArray* contents = %orig;
    if(!contents) return contents;
    NSMutableArray* filtered = [NSMutableArray arrayWithCapacity:contents.count];
    for(NSString* item in contents) {
        if(![_andromeda isPathJailbreakRelated:item]) {
            [filtered addObject:item];
        }
    }
    return [filtered copy];
}

- (NSArray*)contentsOfDirectoryAtURL:(NSURL*)url includingPropertiesForKeys:(NSArray*)keys options:(NSDirectoryEnumerationOptions)mask error:(NSError**)error {
    if(url.path && [_andromeda isPathRestricted:url.path]) {
        if(error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileReadNoPermissionError userInfo:nil];
        return @[];
    }
    return %orig;
}

- (NSDictionary*)attributesOfItemAtPath:(NSString*)path error:(NSError**)error {
    if(path && [_andromeda isPathRestricted:path]) {
        if(error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileReadNoPermissionError userInfo:nil];
        return nil;
    }
    return %orig;
}

- (NSDictionary*)attributesOfFileSystemForPath:(NSString*)path error:(NSError**)error {
    if(g_andromeda_depth) return %orig;
    if(path && [_andromeda isPathRestricted:path]) {
        g_andromeda_depth++;
        NSDictionary* r = [self attributesOfFileSystemForPath:@"/var/mobile" error:error];
        g_andromeda_depth--;
        return r;
    }
    return %orig;
}

- (BOOL)isReadableFileAtPath:(NSString*)path {
    if(path && [_andromeda isPathRestricted:path]) return NO;
    return %orig;
}

- (BOOL)isWritableFileAtPath:(NSString*)path {
    if(path && [_andromeda isPathRestricted:path]) return NO;
    return %orig;
}

- (BOOL)isExecutableFileAtPath:(NSString*)path {
    if(path && [_andromeda isPathRestricted:path]) return NO;
    return %orig;
}

- (BOOL)isDeletableFileAtPath:(NSString*)path {
    if(path && [_andromeda isPathRestricted:path]) return NO;
    return %orig;
}

- (BOOL)createDirectoryAtPath:(NSString*)path withIntermediateDirectories:(BOOL)intDir attributes:(NSDictionary*)attrs error:(NSError**)error {
    if(path && [_andromeda isPathRestricted:path]) {
        if(error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileWriteNoPermissionError userInfo:nil];
        return NO;
    }
    return %orig;
}

- (BOOL)copyItemAtPath:(NSString*)srcPath toPath:(NSString*)dstPath error:(NSError**)error {
    if((srcPath && [_andromeda isPathRestricted:srcPath]) || (dstPath && [_andromeda isPathRestricted:dstPath])) {
        if(error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileWriteNoPermissionError userInfo:nil];
        return NO;
    }
    return %orig;
}

- (BOOL)moveItemAtPath:(NSString*)srcPath toPath:(NSString*)dstPath error:(NSError**)error {
    if((srcPath && [_andromeda isPathRestricted:srcPath]) || (dstPath && [_andromeda isPathRestricted:dstPath])) {
        if(error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileWriteNoPermissionError userInfo:nil];
        return NO;
    }
    return %orig;
}

- (BOOL)removeItemAtPath:(NSString*)path error:(NSError**)error {
    if(path && [_andromeda isPathRestricted:path]) {
        if(error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileWriteNoPermissionError userInfo:nil];
        return NO;
    }
    return %orig;
}

- (BOOL)createSymbolicLinkAtPath:(NSString*)path withDestinationPath:(NSString*)destPath error:(NSError**)error {
    if((path && [_andromeda isPathRestricted:path]) || (destPath && [_andromeda isPathRestricted:destPath])) {
        if(error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileWriteNoPermissionError userInfo:nil];
        return NO;
    }
    return %orig;
}

- (BOOL)linkItemAtPath:(NSString*)srcPath toPath:(NSString*)dstPath error:(NSError**)error {
    if((srcPath && [_andromeda isPathRestricted:srcPath]) || (dstPath && [_andromeda isPathRestricted:dstPath])) {
        if(error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileWriteNoPermissionError userInfo:nil];
        return NO;
    }
    return %orig;
}

- (NSDirectoryEnumerator*)enumeratorAtPath:(NSString*)path {
    if(path && [_andromeda isPathRestricted:path]) return nil;
    return %orig;
}

- (NSDirectoryEnumerator*)enumeratorAtURL:(NSURL*)url includingPropertiesForKeys:(NSArray*)keys options:(NSDirectoryEnumerationOptions)mask errorHandler:(BOOL (^)(NSURL*, NSError*))handler {
    if(url.path && [_andromeda isPathRestricted:url.path]) return nil;
    return %orig;
}

%end

%hook NSFileHandle

+ (id)fileHandleForReadingAtPath:(NSString*)path {
    if(path && [_andromeda isPathRestricted:path]) return nil;
    return %orig;
}

+ (id)fileHandleForWritingAtPath:(NSString*)path {
    if(path && [_andromeda isPathRestricted:path]) return nil;
    return %orig;
}

+ (id)fileHandleForUpdatingAtPath:(NSString*)path {
    if(path && [_andromeda isPathRestricted:path]) return nil;
    return %orig;
}

+ (id)fileHandleForReadingFromURL:(NSURL*)url error:(NSError**)error {
    if(url.path && [_andromeda isPathRestricted:url.path]) {
        if(error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileReadNoPermissionError userInfo:nil];
        return nil;
    }
    return %orig;
}

+ (id)fileHandleForWritingToURL:(NSURL*)url error:(NSError**)error {
    if(url.path && [_andromeda isPathRestricted:url.path]) {
        if(error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileWriteNoPermissionError userInfo:nil];
        return nil;
    }
    return %orig;
}

+ (id)fileHandleForUpdatingURL:(NSURL*)url error:(NSError**)error {
    if(url.path && [_andromeda isPathRestricted:url.path]) {
        if(error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileWriteNoPermissionError userInfo:nil];
        return nil;
    }
    return %orig;
}

%end

%hook NSFileVersion
+ (NSArray*)otherVersionsOfItemAtURL:(NSURL*)url {
    if(url.path && [_andromeda isPathRestricted:url.path]) return @[];
    return %orig;
}
+ (NSArray*)unresolvedConflictVersionsOfItemAtURL:(NSURL*)url {
    if(url.path && [_andromeda isPathRestricted:url.path]) return @[];
    return %orig;
}
%end

%hook NSFileWrapper
- (instancetype)initWithURL:(NSURL*)url options:(NSFileWrapperReadingOptions)options error:(NSError**)error {
    if(url.path && [_andromeda isPathRestricted:url.path]) {
        if(error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileReadNoPermissionError userInfo:nil];
        return nil;
    }
    return %orig;
}
%end

%ctor {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        @try {
            if(andromeda_shouldInitHooks() && andromeda_prefEnabled(@"Hook_Filesystem")) {
                DLog(@"module Filesystem: init");
                %init;
                DLog(@"module Filesystem: done");
            }
        } @catch(NSException *e) {}
    });
}
