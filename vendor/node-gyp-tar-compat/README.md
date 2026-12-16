# node-gyp tar compatibility

node-gyp still passes a writable tar extractor into its download pipeline.
Patched node-tar 8 takes a Web ReadableStream instead. This adapter forwards
file extraction unchanged and bridges only the streamed extraction used by
node-gyp; the archive parser is the pinned upstream npm package. Electron
Builder uses upstream tar directly.

Remove the adapter and scoped overrides when both build tools declare support
for a patched tar release.
