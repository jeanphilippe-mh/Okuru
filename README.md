# Okuru
**送る (Okuru, “to send”)** lets you share passwords and files securely with temporary links.

A Go and Echo reimplementation of [Snappass](https://github.com/pinterest/snappass), Okuru supports browser uploads, a [file transfer API](docs/file-transfer-api.md) for direct and resumable uploads, and a [secrets API](docs/api.md) for passwords and text.

## Security

Passwords are encrypted using **Fernet symmetric encryption** from the cryptography library. A random unique key is generated for each password and is never stored.
It is rather sent as part of the password link. 

This means that even if someone has access to the Redis store, the passwords are still safe.

### Passwords and text secrets

Passwords and text secrets are encrypted and authenticated with **Fernet** before they are stored in Redis. Okuru generates a random Fernet key for each secret and includes it in the secret's link; the key is not stored in the Redis record. Someone with only the encrypted Redis record cannot decrypt the secret without the corresponding key. Redis still contains metadata such as the expiry time and view count.

### Files

Okuru packages files as ZIP archives and encrypts them at rest with **age**. It uses age scrypt when the sender provides a password and a fresh hybrid age identity (ML-KEM-768 + X25519) otherwise. The recipient downloads a standard ZIP after Okuru authenticates and decrypts the archive.

## Requirements

* You can use **Debian 13** "Trixie" (https://www.debian.org/distrib/).
* Redis package with **notify-keyspace-events KEA** set on redis.conf.
* **Go 1.27.5** or later, as specified in [go.mod](go.mod).

## Installation

Follow the [Go installation instructions](https://go.dev/doc/install) for your platform. On Debian ARM64, download [go1.27.5.linux-arm64.tar.gz](https://go.dev/dl/go1.27.5.linux-arm64.tar.gz) and verify its SHA-256 checksum against the [official Go downloads](https://go.dev/dl/) before extracting it into a fresh Go directory.

For a new checkout, build Okuru with the dependencies recorded in `go.mod` and `go.sum`.

```sh
go version
git clone https://github.com/jeanphilippe-mh/Okuru.git
cd Okuru
go mod download
go mod verify
go build -mod=readonly -o Okuru .
go version -m ./Okuru
```

After a Go upgrade, rebuild Okuru and restart the service with the new binary. See [security verification](docs/security-verification.md) for the checks to run before deployment.

### Run locally

* Place the TLS certificate chain in `cert.pem` and its private key in `key.pem` in the Okuru directory.
* Copy `.env.dist` to `.env` and review the settings for your installation. When enabling short links or configuring absolute API links, set `OKURU_SHORTLINK_PUBLIC_ORIGIN` to the HTTPS origin that serves your Okuru instance.
* In Bash, load the settings with `set -a && source .env && set +a`, then run `./Okuru`.
* The Okuru HTTPS listener requires HTTP/2 over TLS 1.3. Behind Apache, use an `h2://` upstream. The public virtual host can still serve HTTP/1.1. See [Apache deployment](docs/apache-deployment.md#proxy-to-the-http2-only-backend).

## Configuration

You can configure the following via environment variables.

**NO_SSL**: if you are not using SSL/HTTPS. This will affect the URL that are generated.

**REDIS_HOST**: this should be set by Redis, but you can override it if you want. Defaults to "localhost".

**REDIS_PORT**: is the port redis is serving on, defaults to 6379.

**REDIS_PASSWORD** supplies the Redis authentication password. It is empty by default.

**REDIS_TLS** enables verified TLS 1.2 or newer. Set it to `true` for Redis outside the loopback interface or whenever `REDIS_PASSWORD` is set. The default is `false`. See [Redis transport](docs/redis-transport.md).

**REDIS_TLS_SERVER_NAME** optionally sets the identity verified in the Redis certificate. It defaults to `REDIS_HOST` and does not change the connection address. For example, use `REDIS_HOST=127.0.0.1` and `REDIS_TLS_SERVER_NAME=redis.example.com` when Redis listens on loopback and its certificate covers `redis.example.com`.

**REDIS_TLS_CA_FILE** is an optional absolute path to a PEM CA bundle readable by Okuru. When set, the bundle replaces the system trust store for the Redis connection.

**REDIS_DB**: is the database that you want to use on this redis server. Defaults to db 0.

**REDIS_PREFIX**: (optional, defaults to "okuru_") prefix used on redis keys to prevent collisions with other potential clients.

**OKURU_REDIS_SECRET_MAX_KEYS** limits the total number of keys in the selected Redis database when creating secrets or admitting prepared uploads. The default is `2048` and includes keys belonging to other applications.

**OKURU_APP_PORT**: (optional) the port on which the app will run.

**OKURU_TRUSTED_PROXY_CIDRS** lists trusted reverse proxies as comma-separated CIDR ranges. Configure it only for proxies that overwrite or append the actual client address to `X-Forwarded-For`. Okuru ignores forwarding headers when the setting is empty. See [client admission](docs/client-admission.md).

**OKURU_SHORTLINK_REDIS_DB** and **OKURU_SHORTLINK_PUBLIC_ORIGIN**: Optional short-link storage database and canonical HTTPS public origin. Both must be configured to enable short links; see `docs/short-links.md`.

**OKURU_SHORTLINK_BITS**: Randomness for new aliases: `128` (22 characters, default) or `256` (43 characters). Both sizes use the current alias format and remain resolvable until expiry when this setting changes.

**OKURU_TOKEN_SEPARATOR**: The token that will separate the keys in the URL. You might not need to change this. It defaults to "~".

**OKURU_DISCLAIMER**: If you want/need to display a disclaimer at the bottom of the page, add this. This can be html but need to be inline in this file. If you want only text, use \n to add breakline.

**OKURU_COPYRIGHT**: If you want/need to display a copyright at the bottom of the page, add this. This can be html but need to be inline in this file.

**OKURU_LOGO**: If you want to use a logo, put it in public/images/ and provide the relative path of the logo to this point. The height is arbitrary set to 45px height.

**OKURU_APP_NAME**: The name of the application.

**OKURU_FILE_FOLDER**: The folder that will be used to store the uploaded files. It can be a relative or an absolute path. It defaults to **data/**.

**OKURU_MAX_FILE_SIZE** limits the combined size of the selected files before archiving, in MiB. The default is `1024` (1 GiB).

**OKURU_UPLOAD_CHUNKS** enables resumable tus uploads when set to `true`. It defaults to `false` when unset. Prepared uploads and resumable uploads also require Redis admission. See the [file transfer API](docs/file-transfer-api.md).

**OKURU_UPLOAD_CHUNKS_SIZE** sets the maximum size of a tus PATCH in decimal MB. It accepts whole numbers from `1` to `100` and defaults to `100` (100,000,000 bytes). An invalid value prevents new resumable uploads.

**OKURU_DOWNLOAD_SESSION_TIMEOUT** sets the total time after the download POST to start or resume the ZIP. The default is `900` seconds (15 minutes). A response already in progress can finish after this deadline.

**OKURU_DOWNLOAD_RESUME_TIMEOUT** sets the time to resume after Okuru detects an interruption. The default is `300` seconds (5 minutes). A resume must still be within the original session and share lifetimes. See [download continuation](docs/download-resume.md).

**OKURU_ZIP_COMPRESSION**: The ZIP compression mode: store | deflate | auto. Default is store.

**OKURU_ZIP_AUTO_THRESHOLD_MB**: The ZIP compression threshold (in MB) for 'auto' mode (default 100 if unset or invalid).

## Credits

* [Pinterest's snappass](https://github.com/pinterest/snappass) for the original software and idea.
* [Labstack's Echo framework](https://github.com/labstack/echo) for the web framework.
* [flosch/pongo2](https://github.com/flosch/pongo2) for the template renderer.
* Filippo Valsorda and the [age contributors](https://github.com/FiloSottile/age) for archive encryption.
* Keith Rarick and the [fernet-go contributors](https://github.com/fernet/fernet-go) for text secret encryption.
* Gary Burd and the [Redigo contributors](https://github.com/gomodule/redigo) for the Go Redis client.
* Simon Eskildsen and the [Logrus contributors](https://github.com/sirupsen/logrus) for structured logging.
* Gregory J. Oschwald and the [MaxMind DB Reader for Go contributors](https://github.com/oschwald/maxminddb-golang) for MaxMind database lookup.
* Dean Karn and the [validator contributors](https://github.com/go-playground/validator) for input validation.
* The [tus-js-client contributors](https://github.com/tus/tus-js-client) for resumable browser uploads.
* The [Bootstrap authors](https://github.com/twbs/bootstrap) for the interface components.
* Cure53 and the [DOMPurify contributors](https://github.com/cure53/DOMPurify) for HTML sanitization.
* Fonticons, Inc. and the [Font Awesome contributors](https://github.com/FortAwesome/Font-Awesome) for the icons.
* [eraffaelli](https://github.com/eraffaelli/Okuru) for the goland fork/reimplementation.

## LICENCE

[![License](http://img.shields.io/badge/license-mit-blue.svg?style=flat-square)](https://raw.githubusercontent.com/labstack/echo/master/LICENSE)

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.





