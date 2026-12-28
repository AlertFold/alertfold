import { appendFileSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig, type Plugin } from 'vite'

/** In the package of the server, which has them in the binary. */
const PAGES = '../crates/alertfold-server/pages'
/** What is in the pages and is not a script. */
const FILES = ['@fontsource-variable/special-gothic', '@fontsource/special-gothic-expanded-one', 'country-flag-icons']

/** Leaves a small copy of each script and style, so that the server has nothing to compress. */
function gzip(): Plugin {
  const folder = fileURLToPath(new URL(`${PAGES}/assets/`, import.meta.url))
  return {
    name: 'gzip',
    apply: 'build',
    closeBundle() {
      for (const name of readdirSync(folder)) {
        if (/\.(js|css)$/.test(name)) {
          writeFileSync(`${folder}${name}.gz`, gzipSync(readFileSync(folder + name), { level: 9 }))
        }
      }
    },
  }
}

/** Vite only knows of the licenses of scripts. */
function fileLicenses(): Plugin {
  const file = (path: string) => fileURLToPath(new URL(path, import.meta.url))
  return {
    name: 'file-licenses',
    apply: 'build',
    closeBundle() {
      for (const name of FILES) {
        const text = readFileSync(file(`./node_modules/${name}/LICENSE`), 'utf8')
        appendFileSync(file(`${PAGES}/assets/licenses.md`), `\n## ${name}\n\n${text}`)
      }
    },
  }
}

// Where Alertfold listens while the pages are developed.
const server = process.env.ALERTFOLD_URL ?? 'http://127.0.0.1:8080'

export default defineConfig({
  plugins: [react(), tailwindcss(), gzip(), fileLicenses()],
  resolve: { alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) } },
  // An inlined file would need a looser content security policy.
  build: {
    outDir: PAGES,
    emptyOutDir: true,
    assetsInlineLimit: 0,
    // One script for everything: it comes from next door, and is kept.
    chunkSizeWarningLimit: 700,
    modulePreload: { polyfill: false },
    // Of what is in the scripts, which has to go with them.
    license: { fileName: 'assets/licenses.md' },
  },
  server: {
    fs: { allow: ['.', '../locales'] },
    proxy: { '/api': server, '/playground/preview': server, '/playground/send': server, '/theme.js': server },
  },
})
