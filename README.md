# n8n-nodes-xsaber

An [n8n](https://n8n.io/) community node for **[xSaber](https://github.com/Sergey842248/n8n-nodes-xsaber)** handwritten notes stored on your own **Nextcloud** instance.

**xSaber is the successor app to [Saber](https://github.com/saber-notes/saber).** This node works with **xSaber Bundles (`.xsb`, post-quantum encrypted)** as well as **legacy Saber notes (`.sba` / `.sbn2`)**. It pulls files from a custom Nextcloud URL via WebDAV, decrypts legacy notes with your xSaber encryption password and exports them as **PDF**, **PNG**, or **SBA** — including linked/referenced files — with an optional **OpenAI-compatible Vision AI** switch to convert handwriting into computer text. For `.xsb` files it lists and filters by the encrypted metadata, and hands out the decrypted document body.

## Features

- **Custom Nextcloud + xSaber End-to-End Decryption**:
  - Connects to any Nextcloud server URL (including subpaths) using WebDAV (`Basic` auth with password or app password).
  - Verifies your **xSaber Encryption Password** against `config.sbc` (`SHA-256(password + salt)` + `AES-256-SIC/CTR` + `PKCS7`) when the file is present in your Nextcloud files.
  - Decrypts remote hex-encoded `.sbe` paths and `.sbn2` / legacy `.sbn` note payloads and sidecar assets.
- **Flexible Export Scopes**:
  - **Single Page**: Export one specific page from a note.
  - **Whole Document**: Export a full note (or a custom page range like `1, 3-5`).
  - **Folder (All Documents)**: Export every note in a Nextcloud folder (optionally including subfolders and archived notes). `.xsb` files in the folder are decrypted and rendered in the selected output format (PNG/PDF/SBA) just like legacy notes, so an `.xsb`-only folder is never empty.
- **Multiple Output Formats**:
  - **PDF (`.pdf`)**: Vector strokes, shapes, highlighter blend mode, Quill rich text, embedded images, and embedded PDFs.
  - **PNG (`.png`)**: High-resolution rasterization per page (up to `4096px` on the longest side by default).
  - **SBA (`.sba`)**: Self-contained legacy Saber `.sba` ZIP archive (`main.sbn2` + assets) ready to re-import into Saber. For `.xsb` files this is a best-effort conversion (text positions are not preserved).
- **Linked / Referenced Files**:
  - Automatically resolves legacy Saber `.link` cards (notes stored in `Linked/`) and external PDF references (`epdf`), recursively.
  - Output linked files either in the selected export format (`PDF`/`PNG`/`SBA`), as their original embedded file (e.g. raw `.pdf` / `.png`), or both.
- **AI Handwriting-to-Computer-Text Switch (Vision OCR)**:
  - Toggle **Convert Handwriting to Text (AI Vision OCR)** to connect any **OpenAI-compatible Vision API** (OpenAI, OpenRouter, Ollama, LM Studio, vLLM, llama.cpp, Groq, Together, Azure OpenAI, etc.).
  - Convert **all** exported pages/documents, **only selected pages**, or **only selected documents** (supports wildcards like `/School/*`).
  - Returns transcribed Markdown/text in `json.text` and `json.ocr`, and optionally attaches a `.md` binary file.
- **.xsb (xSaber Bundle) Support**:
  - **List .xsb Files**: lists the `.xsb` files of a folder and reads the encrypted metadata of each (one item per file: path, name, type, title, timestamps, sizes, page setup, globals, pens, …).
  - **Filter .xsb Files**: the same listing, filtered **before** output by document type, title (case-insensitive, including localized titles), created/modified before-after, size in bytes, page count, page type/ruling, orientation, page size, custom page sides, grid pattern, paper colour set-or-not, pen presence/tool (e.g. *has pencil pen*), translucent-ink pens, theme, finger-draws, detect-shapes, app version, metadata schema version, and extension keys. An unset filter is no constraint.
  - **Get .xsb File**: reads one `.xsb` by path and outputs the decrypted metadata JSON plus the decrypted body as an n8n binary property, so the note bundle itself can be fetched.
  - `.xsb` files are **post-quantum encrypted** (ML-KEM-768 + HKDF-SHA-256 + AES-256-GCM) and keyed to the device identity that wrote them: the metadata and the body are sealed together, so nothing about a note — not even its title — is readable without the identity private key. The format is specified in the app repository: [docs/xsb-format.md](https://github.com/Sergey842248/xsaber/blob/main/docs/xsb-format.md).

## Installation

### In n8n (Community Nodes)

1. Open **Settings → Community Nodes** in n8n.
2. Click **Install a community node**.
3. Enter `n8n-nodes-xsaber` and install.

### Manual / Local Development

```bash
npm install n8n-nodes-xsaber
```

## Credentials

1. **xSaber API (`xsaberApi`)**:
   - **Nextcloud URL**: Base URL of your Nextcloud instance (e.g. `https://cloud.example.com`).
   - **Username or User ID**: Your Nextcloud username.
   - **Password or App Password**: Your Nextcloud password or an app password from *Nextcloud → Settings → Security*.
   - **xSaber Encryption Password**: The encryption password you set in xSaber (distinct from your Nextcloud password). Used for legacy `.sba` notes.
   - **xSaber .xsb Identity Key**: *(optional — required only for the `.xsb` operations)* The **ML-KEM-768 private half of the device identity** that wrote the `.xsb` files, as unbroken hex (4800 characters, 2400 bytes). It is exported from the device's identity file (`files/xsb_identity.kem` in xSaber) — the app keeps that key wrapped in the Android keystore and cannot hand it out itself, so it must be pulled off the device once and pasted here. A `.xsb` written by one device can only be opened by that device's identity: keep the key as secret as the notes.
2. **xSaber OCR API (`xsaberOcrApi`)** *(required only when Vision OCR is enabled)*:
   - **Base URL**: OpenAI-compatible API base URL (e.g. `https://api.openai.com/v1` or `http://localhost:11434/v1`).
   - **API Key**: Bearer token (optional for local servers without authentication).
   - **Organization / Project ID**: Optional header.

## Development & Testing

```bash
npm install
npm run build
npm test
```

## Troubleshooting

- **`not an .xsb file`** — the file the node read is not an `.xsb` container: wrong file, a truncated upload, or a file that only carries the `.xsb` name. Check the path you passed to **Get .xsb File** (both `Folder/....xsb` and local `/Folder/....xsb` forms are accepted, with or without the extension) and that the sync has finished uploading.
- **`meta.bin did not authenticate (tampered, or keyed for another device)`** — the `.xsb` opened, but its contents did not verify. Either the file was altered after it was written, or it was written by a device whose identity is not the one in **xSaber .xsb Identity Key**. Re-export the identity private key from the device that wrote the file and update the credential.
- **`no .xsb identity key was provided` / `the .xsb identity key is not valid hex` / `is N bytes; an ML-KEM-768 private key is 2400 bytes`** — the `.xsb` operations need the identity key on the `xsaberApi` credential, as the full 2400-byte (4800-hex-character) expanded private key. Export it from the device identity file again — a truncated copy will not open anything.
- **`written by a newer version of xSaber`** — the file's container version is newer than this node reads. Update the node.
- **`Could not download "config.sbc" ... (WebDAV GET config.sbc failed: HTTP 404)`** — the sync settings file is not needed to read legacy `.sbe` files (their key is derived from the encryption password alone, and they use xSaber's default IV). An `.xsb`-only folder, a missing `config.sbc` or a folder migrated to `.xsb` works. A wrong xSaber encryption password still fails, with the decryption error instead.
- **`config.sbc` could not be decrypted / Wrong encryption password** — the encryption password is wrong (or the note was written with a different one). This is a hard error, because every `.sbe` payload is encrypted with that password key.
- **Paths** — there is no fixed sync folder. Note, folder and `.xsb` paths are normal paths in your Nextcloud files (e.g. `/Notes/School/Math.xsb`), chosen with the path fields in the node.

## License

MIT © [Sergey842248](https://github.com/Sergey842248)