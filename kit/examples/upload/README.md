# Accept uploads you cannot read

A server takes files from the public and passes them to a person who works offline.
If somebody copies the server's disk later, the files must be of no use to them. So
the server encrypts each upload at once, and never has the key to open it.

Start in `kit/examples` with Node 24.8 or later.

```sh
node --test upload/upload.test.mts
```

The test makes the keys, sends uploads to the handler, looks at what the server has
on its disk, and opens a file as the person who works offline. It uses no network.

## Use it in a server

1. Make the key pair on the offline computer, and leave the secret key there.
2. Give the server a directory with `recipient.pub`, a `policy` for the purpose
   `upload` without signatures, and an empty folder `files`.
3. Run `hfc id recipient.pub` on the server and `hfc id` on the offline key, and
   compare the two over the phone or in person. Somebody who can
   swap this file can read every later upload.
4. Call `const handle = await uploadHandler(directory)` when the server starts, and
   pass each POST request to `await handle(request)`.

The answer to a good upload is 201 with the name of the file. The name comes from the
server and never from the visitor.

Keep the working directory private and writable, with `files` on the same
filesystem. Only complete uploads appear in `files`. After a crash, check
for scratch files named `.upload-*` beside it. A lost response can mean
the file was already stored. Retrying can create a second copy.

## How it works

The handler reads the body piece by piece into one buffer of 1 MiB and stops as soon
as a body is larger, whatever its length header says. It answers 413. It takes one
upload at a time and answers 503 to a second one, so its memory has a fixed limit.

## What it does not do

- It does not help while an attacker controls the running server. They see
  uploads as they arrive.
- Anyone can upload, and nothing proves who did. Add logins, time limits and a limit
  on disk space in your server. Without a time limit, one slow visitor blocks the rest.
- Your web server may log or buffer the body before this code sees it. Check that.
