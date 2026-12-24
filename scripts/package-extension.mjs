#!/usr/bin/env node
'use strict';

import { execFileSync } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const EXT_DIR = path.join(ROOT_DIR, 'wallet-extension');

function parseArgs(argv) {
  let outDir = path.join(ROOT_DIR, 'dist');
  let checkOnly = false;
  let production = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--out' && argv[i + 1]) {
      outDir = path.resolve(process.cwd(), argv[++i]);
    } else if (a === '--check-only') {
      checkOnly = true;
    } else if (a === '--production') {
      production = true;
    } else if (a === '--help' || a === '-h') {
      console.log('Usage: node scripts/package-extension.mjs [--out dist] [--check-only] [--production]');
      process.exit(0);
    }
  }
  return { outDir, checkOnly, production };
}

function collectExtensionFiles(dir, relBase = '') {
  const excludedNames = new Set(['.DS_Store', 'package.json', 'package-lock.json', 'README.md']);
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (excludedNames.has(entry.name) || entry.name.startsWith('.git') || entry.name.endsWith('.map')) {
      continue;
    }
    const full = path.join(dir, entry.name);
    const rel = relBase ? path.posix.join(relBase, entry.name) : entry.name;
    if (entry.isDirectory()) {
      results.push(...collectExtensionFiles(full, rel));
    } else {
      results.push({ full, rel });
    }
  }
  return results;
}

function validateManifestAndSources() {
  const manifestPath = path.join(EXT_DIR, 'manifest.json');
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`Missing manifest.json at ${manifestPath}`);
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  if (manifest.manifest_version !== 3) {
    throw new Error(`Expected manifest_version === 3, got ${manifest.manifest_version}`);
  }
  if (!manifest.name || !manifest.version) {
    throw new Error('Manifest must specify non-empty name and version');
  }
  if (manifest.name.length > 45) {
    throw new Error(`Manifest name exceeds Chrome Web Store limit (${manifest.name.length} > 45)`);
  }
  if (manifest.short_name && manifest.short_name.length > 12) {
    throw new Error(`Manifest short_name exceeds Chrome Web Store limit (${manifest.short_name.length} > 12)`);
  }
  if (!manifest.description || manifest.description.length > 132) {
    const len = manifest.description ? manifest.description.length : 0;
    throw new Error(`Manifest description must be 1-132 chars for Chrome Web Store (got ${len})`);
  }

  const csp = manifest.content_security_policy && manifest.content_security_policy.extension_pages;
  if (!csp || !csp.includes("script-src 'self'")) {
    throw new Error("Manifest content_security_policy.extension_pages must enforce script-src 'self'");
  }
  if (/unsafe-eval|unsafe-inline/i.test(csp)) {
    throw new Error(`Unsafe CSP directive detected: ${csp}`);
  }

  for (const hp of manifest.host_permissions || []) {
    if (hp === '<all_urls>' || hp === '*://*/*') {
      throw new Error(`Overbroad host_permission forbidden for Chrome Web Store review: ${hp}`);
    }
  }

  const requiredPaths = [];
  for (const p of Object.values(manifest.icons || {})) requiredPaths.push(p);
  if (manifest.action && manifest.action.default_popup) requiredPaths.push(manifest.action.default_popup);
  if (manifest.side_panel && manifest.side_panel.default_path) requiredPaths.push(manifest.side_panel.default_path);
  if (manifest.action && manifest.action.default_icon) {
    for (const p of Object.values(manifest.action.default_icon)) requiredPaths.push(p);
  }
  if (manifest.background && manifest.background.service_worker) {
    requiredPaths.push(manifest.background.service_worker);
  }
  for (const cs of manifest.content_scripts || []) {
    for (const jsPath of cs.js || []) requiredPaths.push(jsPath);
  }
  for (const rel of requiredPaths) {
    const abs = path.join(EXT_DIR, rel);
    if (!fs.existsSync(abs)) {
      throw new Error(`Manifest references missing file: ${rel}`);
    }
  }

  const files = collectExtensionFiles(EXT_DIR);
  for (const { full, rel } of files) {
    if (/\.(html|js|css)$/i.test(rel)) {
      const content = fs.readFileSync(full, 'utf8');
      if (/https?:\/\/(fonts\.|cdn\.|unpkg\.com|cdnjs\.|cdn\.jsdelivr)/i.test(content)) {
        throw new Error(`External CDN/font URL forbidden in MV3 extension file: ${rel}`);
      }
      if (rel.endsWith('.html')) {
        const scriptTags = content.match(/<script\b[^>]*>/gi) || [];
        for (const tag of scriptTags) {
          if (!/\bsrc\s*=/i.test(tag)) {
            throw new Error(`Inline <script> without src= violates MV3 CSP in ${rel}`);
          }
        }
        if (/\son[a-z]+\s*=/i.test(content)) {
          throw new Error(`Inline on*= handler violates MV3 CSP in ${rel}`);
        }
        // Strict HTML tag balance, duplicate ID & DOM binding guard
        const voidTags = new Set([
          'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta',
          'param', 'source', 'track', 'wbr', 'path', 'rect', 'circle', 'line', 'polyline', 'polygon',
        ]);
        const stack = [];
        const mainDirectChildren = [];
        const tagRe = /<!--[\s\S]*?-->|<\/?([a-zA-Z][a-zA-Z0-9-]*)([^>]*)>/g;
        let tm;
        while ((tm = tagRe.exec(content))) {
          const fullTag = tm[0];
          if (fullTag.startsWith('<!--')) continue;
          const tName = tm[1].toLowerCase();
          if (voidTags.has(tName) || fullTag.endsWith('/>')) continue;
          const ln = content.slice(0, tm.index).split('\n').length;
          if (fullTag.startsWith('</')) {
            const top = stack.pop();
            if (!top || top.tag !== tName) {
              throw new Error(
                `Unbalanced HTML tag in ${rel} at line ${ln}: got </${tName}>, expected </${top ? top.tag : 'NONE'}> (opened at line ${top ? top.ln : '?'})`
              );
            }
          } else {
            const idMatch = tm[2].match(/\bid="([^"]+)"/);
            const clsMatch = tm[2].match(/\bclass="([^"]+)"/);
            const parent = stack[stack.length - 1];
            if (parent && parent.id === 'view-main') {
              mainDirectChildren.push(`${tName}.${clsMatch ? clsMatch[1] : ''}`);
            }
            stack.push({ tag: tName, ln, id: idMatch ? idMatch[1] : '' });
          }
        }
        if (stack.length > 0) {
          const unclosed = stack.map((s) => `<${s.tag}@L${s.ln}>`).join(', ');
          throw new Error(`Unclosed HTML tags in ${rel}: ${unclosed}`);
        }
        const seenIds = new Set();
        for (const im of content.matchAll(/\bid="([^"]+)"/g)) {
          if (seenIds.has(im[1])) {
            throw new Error(`Duplicate HTML id="${im[1]}" in ${rel}`);
          }
          seenIds.add(im[1]);
        }
        if (rel === 'src/popup.html') {
          if (mainDirectChildren.length !== 2 || mainDirectChildren[0] !== 'div.tab-pages' || mainDirectChildren[1] !== 'nav.w-nav') {
            throw new Error(
              `#view-main direct children must be [div.tab-pages, nav.w-nav], got [${mainDirectChildren.join(', ')}]`
            );
          }
          const popupJs = fs.readFileSync(path.join(EXT_DIR, 'src', 'popup.js'), 'utf8');
          for (const gm of popupJs.matchAll(/getElementById\(['"]([^'"]+)['"]\)/g)) {
            if (!seenIds.has(gm[1])) {
              throw new Error(`popup.js references missing DOM id="${gm[1]}" in src/popup.html`);
            }
          }
        }
      }
      if (rel.endsWith('.js')) {
        if (/\beval\s*\(|new\s+Function\s*\(/i.test(content)) {
          throw new Error(`Dynamic code execution (eval / new Function) forbidden in MV3 extension: ${rel}`);
        }
        try {
          execFileSync(process.execPath, ['--check', full], { stdio: 'pipe' });
        } catch (err) {
          const stderr = err.stderr ? String(err.stderr) : err.message;
          throw new Error(`JavaScript syntax check failed for ${rel}: ${stderr}`);
        }
      }
    }
  }

  const popupHtmlPath = path.join(EXT_DIR, 'src/popup.html');
  const popupJsPath = path.join(EXT_DIR, 'src/popup.js');
  if (fs.existsSync(popupHtmlPath) && fs.existsSync(popupJsPath)) {
    const popupHtml = fs.readFileSync(popupHtmlPath, 'utf8');
    const popupJs = fs.readFileSync(popupJsPath, 'utf8');
    const htmlIds = new Set([...popupHtml.matchAll(/\bid\s*=\s*"([^"]+)"/g)].map((m) => m[1]));
    const referencedIds = [...new Set([...popupJs.matchAll(/getElementById\(\s*['"]([^'"]+)['"]\s*\)/g)].map((m) => m[1]))];
    const missingIds = referencedIds.filter((id) => !htmlIds.has(id));
    if (missingIds.length > 0) {
      throw new Error(`src/popup.js references DOM IDs missing from src/popup.html: ${missingIds.join(', ')}`);
    }
  }

  return { manifest, files };
}

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function isLocalOriginPattern(pat) {
  return /^https?:\/\/(127\.0\.0\.1|localhost)(:|\/|$)/i.test(String(pat || '').trim());
}

function buildProductionManifest(manifest) {
  const cloned = JSON.parse(JSON.stringify(manifest));
  cloned.host_permissions = (cloned.host_permissions || []).filter((h) => !isLocalOriginPattern(h));
  if (!cloned.host_permissions.includes('https://teleporter.finance/*')) {
    throw new Error('Production manifest must include https://teleporter.finance/* in host_permissions');
  }
  if (cloned.host_permissions.some(isLocalOriginPattern)) {
    throw new Error('Production manifest still contains localhost or 127.0.0.1 in host_permissions');
  }
  cloned.content_scripts = (cloned.content_scripts || []).map((cs) => {
    const filteredMatches = (cs.matches || []).filter((m) => !isLocalOriginPattern(m));
    if (!filteredMatches.includes('https://teleporter.finance/*')) {
      throw new Error('Production content_scripts entry must include https://teleporter.finance/*');
    }
    if (filteredMatches.some(isLocalOriginPattern)) {
      throw new Error('Production content_scripts still contains localhost or 127.0.0.1');
    }
    return { ...cs, matches: filteredMatches };
  });
  return cloned;
}

function main() {
  const { outDir, checkOnly, production } = parseArgs(process.argv.slice(2));
  const { manifest: rawManifest, files } = validateManifestAndSources();
  const manifest = production ? buildProductionManifest(rawManifest) : rawManifest;
  console.log(
    `✓ Audited Quantum Teleport Wallet v${manifest.version}${production ? ' [production]' : ''} (${files.length} bundle files, MV3 CSP clean)`
  );

  if (checkOnly) {
    return;
  }

  const bundleName = production
    ? `quantum-teleport-wallet-v${manifest.version}-production`
    : `quantum-teleport-wallet-v${manifest.version}`;
  const stageDir = path.join(outDir, bundleName);
  const zipPath = path.join(outDir, `${bundleName}.zip`);

  fs.rmSync(stageDir, { recursive: true, force: true });
  fs.rmSync(zipPath, { force: true });
  fs.mkdirSync(stageDir, { recursive: true });

  let stagedCount = 0;
  for (const { full, rel } of files) {
    if (path.basename(rel) === '.DS_Store') {
      throw new Error(`Unexpected .DS_Store in bundle list: ${rel}`);
    }
    if (production && rel === 'src/embed_bridge.js') {
      continue;
    }
    const dest = path.join(stageDir, rel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    if (production && rel === 'manifest.json') {
      fs.writeFileSync(dest, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
    } else if (production && rel === 'src/popup.html') {
      const cleanedHtml = fs
        .readFileSync(full, 'utf8')
        .replace(/^\s*<script[^>]+embed_bridge\.js[^>]*><\/script>\r?\n?/gm, '');
      if (cleanedHtml.includes('embed_bridge.js')) {
        throw new Error('Production src/popup.html still references embed_bridge.js');
      }
      fs.writeFileSync(dest, cleanedHtml, 'utf8');
    } else {
      fs.copyFileSync(full, dest);
    }
    stagedCount += 1;
  }

  const tempPkgPath = path.join(stageDir, 'package.json');
  fs.writeFileSync(tempPkgPath, '{"type":"module"}\n', 'utf8');
  try {
    for (const stagedRel of ['src/popup.js', 'src/background.js']) {
      const stagedPath = path.join(stageDir, stagedRel);
      if (fs.existsSync(stagedPath)) {
        execFileSync(process.execPath, ['--check', stagedPath], { stdio: 'pipe' });
      }
    }
  } finally {
    fs.rmSync(tempPkgPath, { force: true });
  }

  // Normalize mtimes recursively so rebuilt .zip archives produce identical deterministic SHA-256 hashes
  const FIXED_MTIME = new Date('2026-01-01T00:00:00Z');
  function normalizeMtimes(dirPath) {
    for (const ent of fs.readdirSync(dirPath, { withFileTypes: true })) {
      const p = path.join(dirPath, ent.name);
      if (ent.isDirectory()) normalizeMtimes(p);
      fs.utimesSync(p, FIXED_MTIME, FIXED_MTIME);
    }
    fs.utimesSync(dirPath, FIXED_MTIME, FIXED_MTIME);
  }
  normalizeMtimes(stageDir);

  execFileSync('/usr/bin/zip', ['-q', '-r', '-X', zipPath, bundleName], {
    cwd: outDir,
    env: { ...process.env, TZ: 'UTC' },
  });
  const zipSha = sha256File(zipPath);

  const stagedRels = files
    .map((f) => f.rel)
    .filter((rel) => !(production && rel === 'src/embed_bridge.js'))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const sumLines = [
    `${zipSha}  ${bundleName}.zip`,
    ...stagedRels.map((rel) => `${sha256File(path.join(stageDir, rel))}  ${bundleName}/${rel}`),
  ];

  const sumsPath = path.join(outDir, 'SHA256SUMS.txt');
  fs.writeFileSync(sumsPath, sumLines.join('\n') + '\n', 'utf8');

  const checklistPath = path.join(outDir, 'CHROME_WEB_STORE_CHECKLIST.md');
  const checklist = [
    `# Chrome Web Store Release Checklist — ${manifest.name} v${manifest.version}${production ? ' (Production)' : ''}`,
    '',
    `- **Bundle Zip:** \`${bundleName}.zip\` (\`sha256:${zipSha}\`)`,
    `- **Files Packaged:** ${stagedCount} (zero \`.DS_Store\`, zero inline scripts, zero \`unsafe-eval\`${production ? ', zero `embed_bridge.js`' : ''})`,
    `- **Privacy Policy URL:** https://teleporter.finance/site/privacy.html`,
    `- **Production Origins:** ${(manifest.host_permissions || []).filter((h) => /teleporter\.finance/i.test(h)).join(', ')}`,
    `- **CSP:** \`${manifest.content_security_policy.extension_pages}\``,
    `- **Requested Permissions:** ${(manifest.permissions || []).map((p) => `\`${p}\``).join(', ')}`,
    '- **Host Permissions Justification:**',
    ...(manifest.host_permissions || []).map((h) => `  - \`${h}\``),
    '- **Cryptography Accuracy Disclosure:**',
    '  - Bitcoin L1 SegWit v0 (BIP-84) & BIP-174 PSBT signing (secp256k1 ECDSA)',
    '  - Post-quantum Quantum Chain identity & tx signing: NIST FIPS 205 (`SLH-DSA-SHA2-128s`)',
    '  - BIP-360 mainnet `bc1z` outputs remain hard-locked (`ERR_BIP360_MAINNET_NOT_ACTIVATED`)',
    '  - Single-purpose description: Non-custodial Bitcoin & Quantum Teleport Chain browser wallet.',
    '',
  ].join('\n');
  fs.writeFileSync(checklistPath, checklist, 'utf8');

  console.log(`✓ Packaged Chrome Web Store archive: ${zipPath}`);
  console.log(`✓ Wrote checksums: ${sumsPath}`);
  console.log(`✓ Wrote checklist: ${checklistPath}`);
}

main();
