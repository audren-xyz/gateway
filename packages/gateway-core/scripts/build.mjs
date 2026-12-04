import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const pkgRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const distDir = path.join(pkgRoot, 'dist')

fs.rmSync(distDir, { recursive: true, force: true })

const tscBin = path.join(pkgRoot, 'node_modules', '.bin', 'tsc')
execFileSync(tscBin, ['-p', path.join(pkgRoot, 'tsconfig.json')], {
  cwd: pkgRoot,
  stdio: 'inherit',
})

// Normalize extensionless relative ESM imports in emitted .js and .d.ts files so native Node 22+ ESM resolves them cleanly.
const relSpecRe = /(from\s+['"]|import\s*\(\s*['"]|export\s+\*\s+from\s+['"])(\.\.?\/[^'"]+)(['"])/g

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      walk(full)
      continue
    }
    if (!entry.name.endsWith('.js') && !entry.name.endsWith('.d.ts')) continue
    const src = fs.readFileSync(full, 'utf8')
    const rewritten = src.replace(relSpecRe, (whole, prefix, spec, quote) => {
      if (/\.(?:js|mjs|cjs|json|node)$/i.test(spec)) return whole
      const base = path.resolve(path.dirname(full), spec)
      if (fs.existsSync(`${base}.js`) || fs.existsSync(`${base}.d.ts`)) {
        return `${prefix}${spec}.js${quote}`
      }
      if (fs.existsSync(path.join(base, 'index.js')) || fs.existsSync(path.join(base, 'index.d.ts'))) {
        return `${prefix}${spec}/index.js${quote}`
      }
      return whole
    })
    if (rewritten !== src) {
      fs.writeFileSync(full, rewritten, 'utf8')
    }
  }
}

walk(distDir)
