# Native admission clients

The Rust and C++ clients forward standard streams and process status to the
standalone `dispatch_core.host_lease.scheduler` entry point. They do not parse or
modify requests. On POSIX they replace themselves with the scheduler so signals
reach its owner directly. `DISPATCH_CORE_PYTHON` selects the interpreter;
`DISPATCH_CORE_SCHEDULER_MODULE`, when set, must name that exact entry point.

Build with `rustc clients/rust/main.rs -o dispatch-rust` or
`c++ -std=c++17 clients/cpp/main.cpp -o dispatch-cpp`. Run the five client
controls with `python -B -m unittest discover -s clients/tests -p test_clients.py`.
The controls require the real standalone scheduler and both compilers, and use
private temporary runtime directories. `DISPATCH_CORE_TEST_ROOT` may identify
the standalone checkout when it differs from this one.

Request and receipt schema versions are defined by the standalone scheduler;
clients forward bytes unchanged. Admission is not resource usage enforcement.
