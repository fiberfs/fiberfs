# FiberFS

FiberFS is a high performance distributed POSIX filesystem built on S3 compatible storage.

For more information, please visit [fiberfs.io](https://fiberfs.io/).

## Building

```
make
```
FiberFS requires `fuse3` and has 2 optional but recommended package dependencies: `openssl` and `zlib`.
Note: all Makefile commands support parallelism, ex: `make -j4`.

## Running

First make a `fiberfs.conf` file. At minimum, it just needs to define your S3 endpoint:

```
S3_HOST = my-bucket.s3.region123.cloud-provider.com
```

Next run the FiberFS binary to mount the S3 endpoint:

```
./fiberfs [fiberfs.conf] [mount_point]
```

After FiberFS is up and running, you can view the internal shared memory based logs with:

```
./fiberfs_log [mount_point]
```

And to import existing S3 files into FiberFS:

```
./fiberfs_cmd -i [file_path]
```

For more information, please visit [Building and Running FiberFS](https://fiberfs.io/content/building_and_running_fiberfs).

## Testing and Safety

```
make test
```

Note: all Makefile commands support parallelism, ex: `make test -j8`.

* FiberFS supports both runtime and development assertions via `assert()` and `assert_dev()`.
* FiberFS supports reference counting and memory lifetime safety via `fbr_magic_check()`.
* Memory accesses use bounds checking, assertions, and memory safety checks.
* FiberFS has a scriptable testing harness allowing for full userspace access to filesystem operations.
* Individual FiberFS features have comprehensive concurrent access tests.
* Gcov is used to provide testing code coverage reports: `make gcov` `-j8`. Current testing coverage stands at approx 95% of the FiberFS codebase.
* The entire test suite can be run thru valgrind for a complete safety and leak report: `make valgrind` `-j4`
* To build with ASAN: `make ASAN=true` `-j4`

## Contributing

Please review and agree to Section 5 (Contributions) of the FiberFS Community License v1.0.

## Releases

### FiberFS 1.0.0 (2026-11-09)

* Full file support, fiberfs_cmd and importing, read only mounts.

### FiberFS 0.9.3 (2026-10-13)

* Atomic rename, full inode isolation mode, fiberfs_log history.

### FiberFS 0.9.2 (2026-08-06)

* Better defaults, more TLS options, S3 content checksums, sticky DNS, HTTP timings, and more tests.

### FiberFS 0.9.1 (2026-07-15)

* Cluster and CDN configuration. See [building and running FiberFS](https://fiberfs.io/content/building_and_running_fiberfs).

### FiberFS 0.9.0 (2026-07-02)

* Initial FiberFS release. See our [release announcement](https://fiberfs.io/blog/fiberfs_0.9_is_available).
