# AIR fixture smoke-test inputs

These two `.ll` files are the metal2vulkan validation fixtures the
`AdrenoMetal` bridge build assembles with `llvm-as`:

- `crates/metal2vulkan-validation/fixtures/public/examples/runtime_examples.ll`
- `crates/metal2vulkan-validation/fixtures/public/kernel_function_constant_gate_fold.ll`

They are copied from `steelbrain/metal2vulkan` at the pinned translator
commit `46e7cc96a284150bdf19b4a6a7890b0a8bc0ef71`. They are used only by the
CI `llvm-as` compatibility self-test, which verifies that the LLVM 23
assembler installed from conda-forge can parse the LLVM 20+ IR attributes
used by the real bridge fixtures.
