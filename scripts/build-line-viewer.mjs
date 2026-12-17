import { mkdir, writeFile } from 'node:fs/promises'
import path from 'node:path'

import react from '@vitejs/plugin-react'
import { build } from 'vite'

// The local file must work without a web server or a Tauri runtime.
const [bundle] = await build({
  configFile: false,
  plugins: [react()],
  resolve: { alias: { '@': path.resolve('src') } },
  define: { 'process.env.NODE_ENV': '"production"' },
  build: {
    lib: {
      entry: 'src/line-viewer.tsx',
      name: 'LineViewer',
      formats: ['iife'],
    },
    write: false,
    minify: true,
  },
})
const script = bundle.output.find(
  (file) => file.type === 'chunk' && file.isEntry,
)
const style = bundle.output.find(
  (file) => file.type === 'asset' && file.fileName.endsWith('.css'),
)
if (!style || !script) throw new Error('Incomplete viewer bundle')
const output = path.resolve('dist-ssr')
await mkdir(output, { recursive: true })
await writeFile(
  path.join(output, 'line-home.html'),
  `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'none'; base-uri 'none'; form-action 'none'">
<title>家宽首页 · 本地只读</title>
<style>
body{margin:0;display:grid;place-content:center;min-height:100vh;background:#ebf2fb}
body:has([data-skin=moon]){background:#09162a}
#root{width:min(1100px,96vw);margin:2vh auto}
${style.source}
</style>
</head>
<body>
<div id="root"></div>
<script>${script.code.replaceAll(/<\/script/gi, '<\\/script')}</script>
</body>
</html>`,
)
