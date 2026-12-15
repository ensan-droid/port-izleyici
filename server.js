// Port İzleyici - http://localhost/ üzerinde açık portları ve trafik istatistiklerini listeler. Bağımlılık yok, sadece Node.
const http = require('http');
const fs = require('fs');
const path = require('path');
const dns = require('dns');
const { execFile } = require('child_process');

const PORT = Number(process.env.PORT) || 80;

const PS = `
$ErrorActionPreference='SilentlyContinue'
$procs = Get-CimInstance Win32_Process | ForEach-Object {
  [pscustomobject]@{
    pid=[int]$_.ProcessId
    name=$_.Name
    path=$_.ExecutablePath
    cmd=$_.CommandLine
    rx=[double]$_.ReadTransferCount
    tx=[double]$_.WriteTransferCount
  }
}
$tcp = Get-NetTCPConnection | ForEach-Object {
  [pscustomobject]@{
    la=$_.LocalAddress
    lp=[int]$_.LocalPort
    ra=$_.RemoteAddress
    rp=[int]$_.RemotePort
    st=[string]$_.State
    pid=[int]$_.OwningProcess
    ct=if($_.CreationTime){$_.CreationTime.ToString('o')}else{''}
  }
}
$udp = Get-NetUDPEndpoint | ForEach-Object {
  [pscustomobject]@{
    la=$_.LocalAddress
    lp=[int]$_.LocalPort
    pid=[int]$_.OwningProcess
  }
}
$net = Get-NetAdapterStatistics | ForEach-Object {
  [pscustomobject]@{
    name=$_.Name
    rx=[double]$_.ReceivedBytes
    tx=[double]$_.SentBytes
  }
}
[pscustomobject]@{procs=@($procs);tcp=@($tcp);udp=@($udp);net=@($net)} | ConvertTo-Json -Compress -Depth 4
`;

function collectSnapshot() {
  return new Promise((resolve, reject) => {
    execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', PS],
      { maxBuffer: 64 * 1024 * 1024, windowsHide: true }, (err, out) => {
        if (err) return reject(err);
        try {
          const j = JSON.parse(out || '{}');
          resolve({
            procs: Array.isArray(j.procs) ? j.procs : (j.procs ? [j.procs] : []),
            tcp: Array.isArray(j.tcp) ? j.tcp : (j.tcp ? [j.tcp] : []),
            udp: Array.isArray(j.udp) ? j.udp : (j.udp ? [j.udp] : []),
            net: Array.isArray(j.net) ? j.net : (j.net ? [j.net] : [])
          });
        } catch (e) { reject(e); }
      });
  });
}

// Bir TCP portuna HTTP isteği atıp web arayüzü var mı bak
function probe(port, address) {
  const host = (address === '0.0.0.0' || address === '::') ? '127.0.0.1' : (address === '::1' ? '::1' : address);
  return new Promise(resolve => {
    const req = http.request({ host, port, path: '/', method: 'GET', timeout: 1200,
      headers: { 'User-Agent': 'PortIzleyici', 'Accept': 'text/html', 'Connection': 'close' } }, res => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', c => { if (body.length < 20000) body += c; });
      const done = () => {
        const m = body.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
        resolve({ ok: true, status: res.statusCode, server: res.headers.server || '',
          type: res.headers['content-type'] || '', title: m ? m[1].trim().slice(0, 120) : '' });
      };
      res.on('end', done); res.on('close', done); res.on('error', done);
      setTimeout(done, 1200);
    });
    req.on('timeout', () => { req.destroy(); resolve({ ok: false }); });
    req.on('error', () => resolve({ ok: false }));
    req.end();
  });
}

const DB = { 1433: 'SQL Server', 1434: 'SQL Server Browser', 3306: 'MySQL', 5432: 'PostgreSQL', 27017: 'MongoDB', 6379: 'Redis', 1521: 'Oracle', 9200: 'Elasticsearch', 5984: 'CouchDB' };
const WELL = { 80: 'HTTP', 135: 'RPC', 139: 'NetBIOS', 443: 'HTTPS', 445: 'SMB (dosya paylaşımı)', 3389: 'Uzak Masaüstü', 5040: 'Windows CDP', 5357: 'WSDAPI', 7680: 'Teslimat En İyileştirme', 22: 'SSH', 21: 'FTP', 5353: 'mDNS', 1900: 'SSDP/UPnP', 5355: 'LLMNR', 137: 'NetBIOS Ad', 138: 'NetBIOS Datagram', 3702: 'WS-Discovery', 53: 'DNS', 67: 'DHCP', 123: 'NTP' };
const PORT_PURPOSE = {
  20: 'FTP Veri (Şifresiz dosya aktarımı)', 21: 'FTP Kontrol (Şifresiz dosya aktarımı)',
  22: 'SSH / SFTP (Şifreli uzak terminal)', 23: 'Telnet (Şifresiz uzak terminal - Riskli)',
  25: 'SMTP (E-posta gönderimi)', 53: 'DNS (Alan adı çözümleme)',
  80: 'HTTP (Şifresiz web trafiği)', 110: 'POP3 (E-posta alma)',
  123: 'NTP (Saat eşitleme)', 143: 'IMAP (E-posta alma)',
  443: 'HTTPS / TLS (Şifreli web ve API trafiği)', 445: 'SMB (Dosya paylaşımı - Dışa açık olmamalı)',
  465: 'SMTPS (Şifreli e-posta gönderimi)', 587: 'SMTP Submission (E-posta gönderimi)',
  993: 'IMAPS (Şifreli e-posta)', 995: 'POP3S (Şifreli e-posta)',
  1194: 'OpenVPN', 1433: 'SQL Server Veritabanı', 3306: 'MySQL Veritabanı',
  3389: 'RDP (Uzak Masaüstü)', 3478: 'STUN/TURN (Ses/Görüntü görüşmesi)',
  5060: 'SIP (VoIP telefon)', 5222: 'XMPP / Mesajlaşma',
  5228: 'Google Play / Push Bildirimleri', 5432: 'PostgreSQL Veritabanı',
  5900: 'VNC (Uzak ekran)', 6379: 'Redis Veritabanı',
  6667: 'IRC (Sohbet / Botnet sık kullanır)', 8080: 'Alternatif HTTP / Proxy',
  8443: 'Alternatif HTTPS', 9001: 'Tor / Özel Servis',
  19302: 'Google WebRTC (Ses/Görüntü)', 21115: 'RustDesk (Uzak Masaüstü)',
  21116: 'RustDesk (Uzak Masaüstü)', 21117: 'RustDesk Relay',
  21118: 'RustDesk Web', 21119: 'RustDesk',
  4444: 'Bilinen Ters Kabuk / Riskli Port', 1337: 'Riskli / Özel Port', 31337: 'Riskli / Özel Port'
};
function getPortPurpose(p) {
  if (PORT_PURPOSE[p]) return PORT_PURPOSE[p];
  if (p >= 49152) return 'Geçici / Dinamik Port (Uygulama oturumu)';
  if (p >= 1024) return 'Kayıtlı Uygulama Portu';
  return 'Sistem / Standart Port';
}
const SYSTEM = /^(system|svchost\.exe|lsass\.exe|wininit\.exe|services\.exe|spoolsv\.exe|system idle process|registry|smss\.exe|csrss\.exe|winlogon\.exe|dwm\.exe|fontdrvhost\.exe|sihost\.exe|dasHost\.exe|wlanext\.exe)$/i;
const DEV = /^(node|python|pythonw|py|java|javaw|deno|bun|php|ruby|go|dotnet|code|cursor|npm|npx|vite|uvicorn|gunicorn|flask|cargo|rustc)(\.exe)?$/i;

function categorize(s) {
  if (s.web) return 'gui';
  if (DB[s.port] && s.proto === 'TCP') return 'db';
  if (s.name && SYSTEM.test(s.name)) return 'sistem';
  if (s.name && DEV.test(s.name)) return 'gelistirme';
  return 'diger';
}

function classifyIp(ip) {
  if (!ip || ip === '0.0.0.0' || ip === '::' || ip === '::1' || ip.startsWith('127.')) return 'local';
  if (ip.startsWith('10.') || ip.startsWith('192.168.') || ip.startsWith('169.254.') ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(ip) || /^fe80:/i.test(ip) || /^f[cd]/i.test(ip)) return 'lan';
  return 'ext';
}

const dnsCache = new Map();
function resolveHost(ip) {
  if (!ip || classifyIp(ip) === 'local') return Promise.resolve('');
  const hit = dnsCache.get(ip);
  if (hit && Date.now() - hit.t < 300000) return Promise.resolve(hit.host);
  return new Promise(resolve => {
    let done = false;
    const timer = setTimeout(() => { if (!done) { done = true; resolve(''); } }, 600);
    dns.reverse(ip, (err, hosts) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      const h = (!err && hosts && hosts[0]) ? hosts[0] : '';
      dnsCache.set(ip, { host: h, t: Date.now() });
      resolve(h);
    });
  });
}

const ipInfoCache = new Map();
function lookupIpInfo(ip) {
  if (!ip || classifyIp(ip) !== 'ext') return Promise.resolve(null);
  const hit = ipInfoCache.get(ip);
  if (hit && Date.now() - hit.t < 3600000) return Promise.resolve(hit.info);
  return new Promise(resolve => {
    let done = false;
    const finish = info => { if (done) return; done = true; ipInfoCache.set(ip, { info, t: Date.now() }); resolve(info); };
    const req = http.get(`http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,city,isp,org,as`, { timeout: 1400 }, res => {
      let body = '';
      res.on('data', c => { if (body.length < 4096) body += c; });
      res.on('end', () => {
        try {
          const j = JSON.parse(body);
          if (j.status === 'success') {
            return finish({ country: j.country || '', city: j.city || '', isp: j.isp || '', org: j.org || j.isp || '', as: j.as || '' });
          }
        } catch (e) {}
        finish(null);
      });
    });
    req.on('timeout', () => { req.destroy(); finish(null); });
    req.on('error', () => finish(null));
  });
}

const sigCache = new Map(); // lowerPath -> { status, valid, isOS, signer, windowsTrusted }
function verifySignatures(paths) {
  const todo = [...new Set(paths.filter(p => p && !sigCache.has(p.toLowerCase())))];
  if (!todo.length) return Promise.resolve();
  return new Promise(resolve => {
    const psList = todo.map(p => `'${p.replace(/'/g, "''")}'`).join(',');
    const cmd = `$ErrorActionPreference='SilentlyContinue'; @(${psList}) | ForEach-Object { $s=Get-AuthenticodeSignature -LiteralPath $_; [pscustomobject]@{p=$_;st=[string]$s.Status;os=[bool]$s.IsOSBinary;sn=if($s.SignerCertificate){$s.SignerCertificate.Subject}else{''}} } | ConvertTo-Json -Compress`;
    execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', cmd],
      { maxBuffer: 8 * 1024 * 1024, windowsHide: true }, (err, out) => {
        if (!err && out) {
          try {
            const arr = JSON.parse(out);
            for (const x of (Array.isArray(arr) ? arr : [arr])) {
              if (!x || !x.p) continue;
              const valid = x.st === 'Valid';
              const isOS = !!x.os;
              const signer = x.sn || '';
              const windowsTrusted = valid && (isOS || /microsoft/i.test(signer)) && /^c:\\windows\\/i.test(x.p);
              sigCache.set(x.p.toLowerCase(), { status: x.st || 'Unknown', valid, isOS, signer, windowsTrusted });
            }
          } catch (e) {}
        }
        for (const p of todo) {
          if (!sigCache.has(p.toLowerCase())) sigCache.set(p.toLowerCase(), { status: 'Unknown', valid: false, isOS: false, signer: '', windowsTrusted: false });
        }
        resolve();
      });
  });
}
function getProcSig(pid, name, p) {
  if ((pid === 4 && /^system$/i.test(name || '')) || (pid === 0 && /^system idle process$/i.test(name || ''))) {
    return { status: 'Valid', valid: true, isOS: true, signer: 'Microsoft Windows Kernel', windowsTrusted: true };
  }
  if (!p && name && SYSTEM.test(name)) {
    const sysPath = path.join('C:\\Windows\\System32', name);
    const cached = sigCache.get(sysPath.toLowerCase());
    if (cached?.windowsTrusted) {
      return { ...cached, signer: 'Korumalı Windows Süreci (System32)' };
    }
  }
  if (!p) return { status: 'None', valid: false, isOS: false, signer: '', windowsTrusted: false };
  return sigCache.get(p.toLowerCase()) || { status: 'Unknown', valid: false, isOS: false, signer: '', windowsTrusted: false };
}
const TRUSTED_ORGS = /google|microsoft|cloudflare|amazon|aws|akamai|fastly|apple|github|anthropic|openai|meta|facebook|discord|valve|steam|oracle|digitalocean|hetzner|ovh|linode|vercel|netlify|adobe|zoom|slack|spotify|netflix|turkcell|turk telekom|vodafone|superonline/i;
const REMOTE_TOOLS = /rustdesk|remoting_network|anydesk|teamviewer|vnc|ngrok|frpc|chisel|screenconnect/i;
const RISKY_PORTS = new Set([23, 4444, 5555, 6667, 1337, 31337, 9001, 3389, 445]);
const UNENC_PORTS = new Set([20, 21, 80, 110, 143, 25]);

function assessTrust(c, procName, procPath, ipInfo, host, sig) {
  const reasons = [];
  let score = 0; // >=2 bad, 1 warn, <=0 ok
  if (sig?.windowsTrusted) {
    reasons.push('İmzalı Windows sistem bileşeni');
    if (c.scope !== 'ext') return { level: 'ok', label: 'Güvenilir (Windows)', reasons };
  } else if (sig?.valid) {
    const cn = (sig.signer || '').match(/CN=([^,]+)/i)?.[1];
    reasons.push(cn ? `İmzalı uygulama (${cn})` : 'Geçerli dijital imza');
  } else if (SYSTEM.test(procName || '') && sig && !sig.valid) {
    score += 2;
    reasons.push('Windows sistem adı taşıyor ancak imzasız/geçersiz imza!');
  }
  if (c.scope !== 'ext') {
    return { level: score >= 2 ? 'bad' : 'ok', label: score >= 2 ? 'Şüpheli' : 'Yerel', reasons: reasons.length ? reasons : [c.scope === 'local' ? 'Bu bilgisayar içi bağlantı' : 'Yerel ağ (LAN) içi bağlantı'] };
  }
  const orgStr = [ipInfo?.org, ipInfo?.isp, ipInfo?.as, host].filter(Boolean).join(' ');
  const trustedOrg = TRUSTED_ORGS.test(orgStr);
  if (trustedOrg) {
    reasons.push(`Bilinen sağlayıcı (${ipInfo?.org || ipInfo?.isp || host})`);
  } else if (orgStr) {
    reasons.push(`Sağlayıcı: ${ipInfo?.org || ipInfo?.isp || host}`);
  } else {
    reasons.push('Sağlayıcı bilgisi doğrulanamadı');
    if (!sig?.valid) score += 1;
  }

  if (RISKY_PORTS.has(c.rp)) {
    score += 2;
    reasons.push(`Riskli hedef port (${c.rp})`);
  } else if (UNENC_PORTS.has(c.rp)) {
    score += 1;
    reasons.push(`Şifresiz port (${c.rp})`);
  } else if (c.rp === 443) {
    reasons.push('Şifreli HTTPS (443)');
  }

  if (REMOTE_TOOLS.test(procName || '')) {
    score += 1;
    reasons.push('Uzaktan erişim aracı');
  }
  if (procPath && /\\(temp|tmp|downloads|appdata\\local\\temp)\\/i.test(procPath)) {
    score += 2;
    reasons.push('Geçici/İndirilenler klasöründen çalışıyor');
  } else if (!procPath && procName && !/^system$/i.test(procName) && !sig?.valid) {
    score += 1;
    reasons.push('Çalıştırılabilir dosya yolu boş');
  }

  // İmzalı uygulamalar (riskli port / Temp klasörü hariç) asla "Şüpheli" işaretlenmez
  if (sig?.valid && score >= 2 && !RISKY_PORTS.has(c.rp) && !(procPath && /\\(temp|tmp|downloads|appdata\\local\\temp)\\/i.test(procPath))) {
    score = 1;
  }

  if (score >= 2) return { level: 'bad', label: 'Şüpheli', reasons };
  if (score === 1) return { level: 'warn', label: 'Dikkat', reasons };
  return { level: 'ok', label: 'Güvenilir', reasons };
}

const prevProc = new Map(); // pid -> { rx, tx, t, baseRx, baseTx }
let prevNet = null;
const portHistory = new Map(); // key -> [{ t, dlSpeed, ulSpeed, inCount, outCount, extCount }]
const detailStore = new Map(); // key -> { inbound, outbound }
const probeCache = new Map(); // "port:addr" -> { web, t }
let externalConns = []; // tüm sistemdeki dış IP bağlantıları

let alertConfig = { ulSpeedMB: 1, dlSpeedMB: 5, ulSessionMB: 100, dlSessionMB: 500, sustainCount: 4 };
const sustainMap = new Map(); // key -> { ulStreak, dlStreak, lastAlertAt, mutedUntil }
const alertLog = []; // son 50 uyarı

function checkAlerts(s, hist, now) {
  if (s.pid === process.pid) { s.alerts = []; s.anomaly = false; return; }
  // İmzalı Windows sistem süreci dış IP'ye bağlı değilse (yalnızca yerel disk/olay günlüğü I/O) uyarı üretme
  if (s.sig?.windowsTrusted && !s.extCount) { s.alerts = []; s.anomaly = false; return; }
  // Hiçbir aktif ağ bağlantısı olmayan süreçlerin yerel disk I/O'sunu ağ trafiği sayma
  if (!s.extCount && !s.inCount && !s.outCount) { s.alerts = []; s.anomaly = false; return; }
  const ulThresh = alertConfig.ulSpeedMB * 1048576;
  const dlThresh = alertConfig.dlSpeedMB * 1048576;
  const ulBig = alertConfig.ulSessionMB * 1048576;
  const dlBig = alertConfig.dlSessionMB * 1048576;

  const st = sustainMap.get(s.key) || { ulStreak: 0, dlStreak: 0, lastAlertAt: 0, mutedUntil: 0 };
  st.ulStreak = s.ulSpeed >= 524288 ? st.ulStreak + 1 : 0;   // >= 512 KB/s sürekli
  st.dlStreak = s.dlSpeed >= 2097152 ? st.dlStreak + 1 : 0;  // >= 2 MB/s sürekli

  const reasons = [];
  if (s.ulSpeed >= ulThresh) reasons.push(`Yüksek Upload (${(s.ulSpeed / 1048576).toFixed(1)} MB/s)`);
  if (s.dlSpeed >= dlThresh) reasons.push(`Yüksek Download (${(s.dlSpeed / 1048576).toFixed(1)} MB/s)`);
  if (st.ulStreak >= 6) reasons.push(`Sürekli Upload (${st.ulStreak} tarama)`);
  if (st.dlStreak >= 6) reasons.push(`Sürekli Download (${st.dlStreak} tarama)`);
  if (s.ulSession >= ulBig) reasons.push(`Büyük Upload (${(s.ulSession / 1048576).toFixed(0)} MB)`);
  if (s.dlSession >= dlBig) reasons.push(`Büyük Download (${(s.dlSession / 1048576).toFixed(0)} MB)`);

  if (hist.length >= 6) {
    const prev = hist.slice(0, -1);
    const avgUl = prev.reduce((a, x) => a + x.ulSpeed, 0) / prev.length;
    const avgDl = prev.reduce((a, x) => a + x.dlSpeed, 0) / prev.length;
    if (s.ulSpeed >= ulThresh && s.ulSpeed > Math.max(avgUl * 5, ulThresh)) reasons.push('Ani Upload sıçraması');
    if (s.dlSpeed >= dlThresh && s.dlSpeed > Math.max(avgDl * 5, dlThresh)) reasons.push('Ani Download sıçraması');
  }

  s.alerts = reasons;
  s.anomaly = reasons.length > 0 && now >= st.mutedUntil;
  if (s.anomaly && now - st.lastAlertAt > 20000) {
    st.lastAlertAt = now;
    alertLog.unshift({
      id: `${now}-${s.key}`,
      t: new Date(now).toISOString(),
      key: s.key,
      proto: s.proto,
      port: s.port,
      pid: s.pid,
      name: s.name,
      dlSpeed: s.dlSpeed,
      ulSpeed: s.ulSpeed,
      extCount: s.extCount,
      reasons
    });
    if (alertLog.length > 50) alertLog.length = 50;
  }
  sustainMap.set(s.key, st);
}

let cache = { t: 0, data: null };
let scanning = null;

async function scan() {
  if (cache.data && Date.now() - cache.t < 2200) return cache.data;
  if (scanning) return scanning;
  scanning = (async () => {
    try {
      const now = Date.now();
      const snap = await collectSnapshot();

      const procMap = new Map();
      for (const p of snap.procs) procMap.set(p.pid, p);

      // Süreç bazlı download/upload hızı (delta)
      const procRates = new Map();
      for (const p of snap.procs) {
        const rx = Number(p.rx) || 0;
        const tx = Number(p.tx) || 0;
        const prev = prevProc.get(p.pid);
        let dlSpeed = 0, ulSpeed = 0, baseRx = rx, baseTx = tx;
        if (prev) {
          baseRx = prev.baseRx;
          baseTx = prev.baseTx;
          const dt = (now - prev.t) / 1000;
          if (dt > 0.2) {
            dlSpeed = Math.max(0, (rx - prev.rx) / dt);
            ulSpeed = Math.max(0, (tx - prev.tx) / dt);
          }
        }
        prevProc.set(p.pid, { rx, tx, t: now, baseRx, baseTx });
        procRates.set(p.pid, {
          dlSpeed: Math.round(dlSpeed),
          ulSpeed: Math.round(ulSpeed),
          dlTotal: rx,
          ulTotal: tx,
          dlSession: Math.max(0, rx - baseRx),
          ulSession: Math.max(0, tx - baseTx)
        });
      }

      // Ağ kartı toplam hızı
      const nicRx = snap.net.reduce((a, n) => a + (Number(n.rx) || 0), 0);
      const nicTx = snap.net.reduce((a, n) => a + (Number(n.tx) || 0), 0);
      let netDlSpeed = 0, netUlSpeed = 0;
      if (prevNet) {
        const dt = (now - prevNet.t) / 1000;
        if (dt > 0.2) {
          netDlSpeed = Math.max(0, Math.round((nicRx - prevNet.rx) / dt));
          netUlSpeed = Math.max(0, Math.round((nicTx - prevNet.tx) / dt));
        }
      }
      prevNet = { rx: nicRx, tx: nicTx, t: now };

      // Aktif TCP bağlantılarını indeksle
      const activeByLocalPort = new Map(); // lp -> conn[]
      const activeByPid = new Map(); // pid -> conn[]
      const extList = [];
      for (const c of snap.tcp) {
        if (c.st === 'Listen') continue;
        const item = {
          la: c.la, lp: c.lp, ra: c.ra, rp: c.rp,
          state: c.st, pid: c.pid, ct: c.ct,
          scope: classifyIp(c.ra)
        };
        if (!activeByLocalPort.has(c.lp)) activeByLocalPort.set(c.lp, []);
        activeByLocalPort.get(c.lp).push(item);
        if (!activeByPid.has(c.pid)) activeByPid.set(c.pid, []);
        activeByPid.get(c.pid).push(item);
        if (item.scope === 'ext') {
          const p = procMap.get(c.pid) || {};
          const rate = procRates.get(c.pid) || { dlSpeed: 0, ulSpeed: 0 };
          extList.push({
            ...item,
            name: p.name || '?',
            path: p.path || '',
            dlSpeed: rate.dlSpeed,
            ulSpeed: rate.ulSpeed,
            portPurpose: getPortPurpose(c.rp)
          });
        }
      }
      externalConns = extList;

      // Dinleyen TCP + UDP soketlerini birleştir
      const map = new Map();
      for (const c of snap.tcp) {
        if (c.st !== 'Listen') continue;
        const k = `TCP:${c.lp}:${c.pid}`;
        if (!map.has(k)) {
          const p = procMap.get(c.pid) || {};
          map.set(k, { key: k, proto: 'TCP', port: c.lp, pid: c.pid, name: p.name || '?', path: p.path || '', cmd: p.cmd || '', addresses: [] });
        }
        map.get(k).addresses.push(c.la);
      }
      for (const u of snap.udp) {
        const k = `UDP:${u.lp}:${u.pid}`;
        if (!map.has(k)) {
          const p = procMap.get(u.pid) || {};
          map.set(k, { key: k, proto: 'UDP', port: u.lp, pid: u.pid, name: p.name || '?', path: p.path || '', cmd: p.cmd || '', addresses: [] });
        }
        map.get(k).addresses.push(u.la);
      }

      const list = [...map.values()];
      const sysFallbacks = list.filter(s => !s.path && s.name && SYSTEM.test(s.name)).map(s => path.join('C:\\Windows\\System32', s.name));
      await verifySignatures([...list.map(s => s.path), ...extList.map(c => c.path), ...sysFallbacks]);
      await Promise.all(list.filter(s => s.proto === 'TCP').map(async s => {
        const addr = s.addresses.find(a => a === '127.0.0.1' || a === '0.0.0.0') || s.addresses[0];
        const ck = `${s.port}:${addr}`;
        const hit = probeCache.get(ck);
        if (hit && now - hit.t < 15000) {
          if (hit.web) s.web = hit.web;
          return;
        }
        const r = await probe(s.port, addr);
        probeCache.set(ck, { web: r.ok ? r : null, t: now });
        if (r.ok) s.web = r;
      }));

      for (const s of list) {
        s.addresses = [...new Set(s.addresses)];
        s.exposed = s.addresses.some(a => a === '0.0.0.0' || a === '::' || (!a.startsWith('127.') && a !== '::1'));
        s.service = DB[s.port] || WELL[s.port] || '';
        s.category = categorize(s);
        s.sig = getProcSig(s.pid, s.name, s.path);

        const rate = procRates.get(s.pid) || { dlSpeed: 0, ulSpeed: 0, dlTotal: 0, ulTotal: 0, dlSession: 0, ulSession: 0 };
        s.dlSpeed = rate.dlSpeed;
        s.ulSpeed = rate.ulSpeed;
        s.dlTotal = rate.dlTotal;
        s.ulTotal = rate.ulTotal;
        s.dlSession = rate.dlSession;
        s.ulSession = rate.ulSession;

        const inbound = (s.proto === 'TCP' ? (activeByLocalPort.get(s.port) || []) : []);
        const outbound = (activeByPid.get(s.pid) || []).filter(c => s.proto !== 'TCP' || c.lp !== s.port);
        s.inCount = inbound.length;
        s.outCount = outbound.length;
        s.extCount = inbound.filter(c => c.scope === 'ext').length + outbound.filter(c => c.scope === 'ext').length;

        detailStore.set(s.key, { inbound, outbound });

        const hist = portHistory.get(s.key) || [];
        hist.push({ t: now, dlSpeed: s.dlSpeed, ulSpeed: s.ulSpeed, inCount: s.inCount, outCount: s.outCount, extCount: s.extCount });
        if (hist.length > 36) hist.shift();
        portHistory.set(s.key, hist);
      }

      list.sort((a, b) => a.port - b.port);
      cache = {
        t: now,
        data: {
          host: require('os').hostname(),
          time: new Date(now).toISOString(),
          net: { dlSpeed: netDlSpeed, ulSpeed: netUlSpeed, rxTotal: nicRx, txTotal: nicTx },
          externalCount: externalConns.length,
          ports: list
        }
      };
      return cache.data;
    } finally {
      scanning = null;
    }
  })();
  return scanning;
}

const INDEX = path.join(__dirname, 'index.html');
const PORT_PAGE = path.join(__dirname, 'port.html');

// Telefon/ağ erişimi: bu bilgisayar PIN'siz, diğer cihazlar PIN ile (AI Hub'daki WEB_PIN) girer. Ağdan sadece okuma; kapatma (kill) yalnızca localhost.
function readPin() {
  try {
    const t = fs.readFileSync(path.join(__dirname, '..', 'ai-hub', '.env'), 'utf8');
    const m = t.match(/^WEB_PIN=(.+)$/m);
    return m ? m[1].trim() : '';
  } catch (e) { return ''; }
}
const crypto = require('crypto');
const sessions = new Set();
const fails = new Map();
const isLocal = req => ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(req.socket.remoteAddress);
const hasSession = req => (req.headers.cookie || '').split(';').some(c => { const [k, v] = c.trim().split('='); return k === 'pizl' && sessions.has(v); });
function loginPage(res, msg) {
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(`<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Port İzleyici</title>
<body style="background:#0b0d12;color:#e6e9f0;font:16px system-ui;display:flex;align-items:center;justify-content:center;height:100vh;margin:0">
<form method=post action=/login style="display:flex;flex-direction:column;gap:12px;width:260px"><b style="font-size:20px">Port İzleyici</b><span style="color:#ff5d6c">${msg || ''}</span>
<input name=pin type=password inputmode=numeric autofocus placeholder=PIN style="padding:12px;border-radius:10px;border:1px solid #232837;background:#12151c;color:#fff;font-size:18px">
<button style="padding:12px;border:0;border-radius:10px;background:#7c8cff;color:#fff;font-size:16px">Giriş</button></form>`);
}
function handleLogin(req, res) {
  const ip = req.socket.remoteAddress;
  const f = fails.get(ip) || { n: 0, t: 0 };
  if (f.n >= 5 && Date.now() - f.t < 300000) { res.writeHead(429); return res.end('Çok fazla deneme. 5 dk bekle.'); }
  let body = '';
  req.on('data', c => { body += c; if (body.length > 200) req.destroy(); });
  req.on('end', () => {
    const pin = new URLSearchParams(body).get('pin') || '';
    const real = readPin();
    const ok = real && pin.length === real.length && crypto.timingSafeEqual(Buffer.from(pin), Buffer.from(real));
    if (ok) {
      fails.delete(ip);
      const tok = crypto.randomBytes(24).toString('hex');
      sessions.add(tok);
      res.writeHead(303, { 'Set-Cookie': `pizl=${tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age=2592000`, Location: '/' });
      return res.end();
    }
    fails.set(ip, { n: (Date.now() - f.t < 300000 ? f.n : 0) + 1, t: Date.now() });
    loginPage(res, 'Yanlış PIN');
  });
}

http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://localhost');
  const url = u.pathname;
  if (!isLocal(req)) {
    if (url === '/login' && req.method === 'POST') return handleLogin(req, res);
    if (!hasSession(req)) return loginPage(res);
  }
  if (url === '/api/ports') {
    try {
      if (u.searchParams.has('fresh')) cache.t = 0;
      const d = await scan();
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(d));
    } catch (e) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: String(e) }));
    }
  } else if (url === '/api/port') {
    try {
      if (u.searchParams.has('fresh')) cache.t = 0;
      const d = await scan();
      const proto = (u.searchParams.get('proto') || 'TCP').toUpperCase();
      const port = Number(u.searchParams.get('port'));
      const pid = Number(u.searchParams.get('pid'));
      const item = d.ports.find(s => s.proto === proto && s.port === port && (!pid || s.pid === pid));
      if (!item) {
        res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
        return res.end(JSON.stringify({ error: 'Port artık aktif değil veya bulunamadı.' }));
      }
      const det = detailStore.get(item.key) || { inbound: [], outbound: [] };
      const uniqueIps = [...new Set([...det.inbound, ...det.outbound].map(c => c.ra))];
      const resolved = new Map();
      const ipInfos = new Map();
      await Promise.all(uniqueIps.slice(0, 30).map(async ip => {
        const [h, info] = await Promise.all([resolveHost(ip), lookupIpInfo(ip)]);
        resolved.set(ip, h);
        ipInfos.set(ip, info);
      }));
      const enrich = c => {
        const host = resolved.get(c.ra) || '';
        const ipInfo = ipInfos.get(c.ra) || null;
        return {
          ...c,
          host,
          ipInfo,
          portPurpose: getPortPurpose(c.rp),
          trust: assessTrust(c, item.name, item.path, ipInfo, host, item.sig)
        };
      };

      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({
        host: d.host,
        time: d.time,
        net: d.net,
        port: item,
        inbound: det.inbound.map(enrich),
        outbound: det.outbound.map(enrich),
        history: portHistory.get(item.key) || []
      }));
    } catch (e) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: String(e) }));
    }
  } else if (url === '/api/external') {
    try {
      if (u.searchParams.has('fresh')) cache.t = 0;
      const d = await scan();
      const uniqueIps = [...new Set(externalConns.map(c => c.ra))];
      const resolved = new Map();
      const ipInfos = new Map();
      await Promise.all(uniqueIps.slice(0, 40).map(async ip => {
        const [h, info] = await Promise.all([resolveHost(ip), lookupIpInfo(ip)]);
        resolved.set(ip, h);
        ipInfos.set(ip, info);
      }));
      const enriched = externalConns.map(c => {
        const host = resolved.get(c.ra) || '';
        const ipInfo = ipInfos.get(c.ra) || null;
        const sig = getProcSig(c.pid, c.name, c.path);
        return {
          ...c,
          host,
          ipInfo,
          sig,
          trust: assessTrust(c, c.name, c.path, ipInfo, host, sig)
        };
      });
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ host: d.host, time: d.time, connections: enriched }));
    } catch (e) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: String(e) }));
    }
  } else if (url === '/api/alerts/clear' && req.method === 'POST') {
    alertLog.length = 0;
    for (const st of sustainMap.values()) st.mutedUntil = Date.now() + 60000;
    cache.t = 0;
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ ok: true }));
  } else if (url === '/api/alerts/config' && req.method === 'POST') {
    let body = '';
    req.on('data', c => { body += c; if (body.length > 1000) req.destroy(); });
    req.on('end', () => {
      try {
        const j = JSON.parse(body || '{}');
        if (Number(j.ulSpeedMB) > 0) alertConfig.ulSpeedMB = Number(j.ulSpeedMB);
        if (Number(j.dlSpeedMB) > 0) alertConfig.dlSpeedMB = Number(j.dlSpeedMB);
        if (Number(j.ulSessionMB) > 0) alertConfig.ulSessionMB = Number(j.ulSessionMB);
        if (Number(j.dlSessionMB) > 0) alertConfig.dlSessionMB = Number(j.dlSessionMB);
        cache.t = 0;
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: true, alertConfig }));
      } catch (e) { res.writeHead(400); res.end('Geçersiz JSON'); }
    });
  } else if (url === '/api/kill' && req.method === 'POST') {
    // Güvenlik: sadece localhost Host/Origin + özel header (başka siteler tetikleyemesin)
    const hostOk = /^localhost(:\d+)?$/i.test(req.headers.host || '');
    const origin = req.headers.origin;
    const originOk = !origin || /^http:\/\/localhost(:\d+)?$/i.test(origin);
    if (!hostOk || !originOk || req.headers['x-port-izleyici'] !== '1') {
      res.writeHead(403); return res.end('yasak');
    }
    let body = '';
    req.on('data', c => { body += c; if (body.length > 1000) req.destroy(); });
    req.on('end', async () => {
      const send = (code, o) => { res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(o)); };
      try {
        const pid = Number(JSON.parse(body).pid);
        cache.t = 0;
        const d = await scan();
        const target = d.ports.find(s => s.pid === pid);
        if (!target) return send(404, { error: 'Bu PID artık bir portu dinlemiyor.' });
        if (pid === process.pid) return send(400, { error: 'Port İzleyici kendini kapatamaz.' });
        if (pid <= 4 || /^(system|lsass\.exe|csrss\.exe|wininit\.exe|services\.exe|smss\.exe|winlogon\.exe|registry)$/i.test(target.name))
          return send(400, { error: target.name + ' Windows\'un çekirdek sürecidir, kapatılamaz.' });
        execFile('taskkill.exe', ['/PID', String(pid), '/F', '/T'], { windowsHide: true }, (err, out, errout) => {
          cache.t = 0;
          if (err) return send(500, { error: (errout || out || String(err)).trim() });
          send(200, { ok: true, name: target.name, pid });
        });
      } catch (e) { send(400, { error: 'Geçersiz istek' }); }
    });
  } else if (url === '/' || url === '/index.html') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    fs.createReadStream(INDEX).pipe(res);
  } else if (url === '/port' || url === '/port.html') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    fs.createReadStream(PORT_PAGE).pipe(res);
  } else { res.writeHead(404); res.end('404'); }
}).listen(PORT, '127.0.0.1', () => console.log('Port İzleyici: http://localhost' + (PORT === 80 ? '' : ':' + PORT) + '/'))
  .on('error', e => { console.error('Başlatılamadı:', e.message); process.exit(1); });
