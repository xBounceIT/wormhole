'use strict';

const { Writable } = require('node:stream');
const tar = require('tar-upstream');

function extract(options, files) {
  if (options?.file || options?.input) return tar.extract(options, files);

  // node-gyp 12.x uses the old sink form in a Node pipeline. Tar 8 consumes
  // a Web ReadableStream instead. Let the pipeline await all disk writes
  // and propagate an error or cancellation without buffering the archive.
  const { readable, writable } = new TransformStream();
  const writer = writable.getWriter();
  const extraction = tar.extract({ ...options, input: readable }, files);
  const destination = Writable.fromWeb(
    new WritableStream({
      write: (chunk) => writer.write(chunk),
      async close() {
        await writer.close();
        await extraction;
      },
      abort: (reason) => writer.abort(reason),
    }),
  );
  void extraction.catch((error) => destination.destroy(error));
  return destination;
}

module.exports = { extract };
