import React, { useCallback, useEffect, useRef, useState } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import NumberFlow from '@number-flow/react';
import { DndContext, PointerSensor, useSensor, useSensors, closestCenter } from '@dnd-kit/core';
import { SortableContext, useSortable, rectSortingStrategy, arrayMove } from '@dnd-kit/sortable';
import { CSS } from '@dnd-kit/utilities';

async function api(method, url, body) {
  const r = await fetch(url, { method, headers: body ? { 'Content-Type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
  return d;
}
const fmtSize = n => n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(2) + ' MB';
const fmtTime = s => s ? new Date(s).toLocaleString('zh-CN', { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '—';
const spring = { type: 'spring', stiffness: 420, damping: 32 };

function Switch({ checked, onChange }) {
  return <label className="switch" onClick={e => e.stopPropagation()}>
    <input type="checkbox" checked={checked} onChange={e => onChange(e.target.checked)} /><i /></label>;
}

function SortableCard({ site, publicURL, onOpen, onCopy, onToggle }) {
  const { attributes, listeners, setNodeRef, transform, transition, isDragging } = useSortable({ id: site.id });
  const style = { transform: CSS.Transform.toString(transform), transition, opacity: isDragging ? .5 : 1, zIndex: isDragging ? 5 : undefined };
  return <motion.article ref={setNodeRef} style={style} className="card" layout
    initial={{ opacity: 0, y: 16 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, scale: .96 }} transition={spring}
    onClick={() => onOpen(site.id)}>
    <h3><span className="drag-handle" {...attributes} {...listeners} onClick={e => e.stopPropagation()} title="拖拽排序">⠿</span>
      {site.title || site.slug}
      <span className={'badge ' + site.mode}>{site.mode === 'protected' ? '🔒 受保护' : '公开'}</span>
      {!site.enabled && <span className="badge off">已停用</span>}</h3>
    <div className="slug">{publicURL(site.slug)}</div>
    <div className="stats">
      <div className="stat"><b><NumberFlow value={site.file_count || 0} /></b><span>文件</span></div>
      <div className="stat"><b><NumberFlow value={site.credential_count || 0} /></b><span>访问限制</span></div>
      <div className="stat"><b><NumberFlow value={site.access_hits || 0} /></b><span>成功访问</span></div>
    </div>
    <div className="cardfoot"><span>最近访问 {fmtTime(site.last_access_at)}</span><span className="sp" />
      <button className="btn small gray" onClick={e => { e.stopPropagation(); onCopy(publicURL(site.slug)); }}>复制链接</button>
      <Switch checked={site.enabled} onChange={v => onToggle(site, v)} />
    </div>
  </motion.article>;
}

function CredRow({ c, onResetPin, onRegenQs, onToggle, onDelete }) {
  const bits = [c.has_pin && 'PIN', c.has_qs_key && 'QS', c.has_short && '短链'].filter(Boolean).join(' · ') || '无';
  return <div className="row"><div className="grow">
    <div className="name">{c.label || '未命名'} <span className="badge">{bits}</span>
      {!c.enabled && <span className="badge off">已停用</span>}</div>
    <div className="sub">已用 {c.used_count}{c.max_uses ? '/' + c.max_uses : ''} 次 · 最近 {fmtTime(c.last_used_at)}
      {c.expires_at ? ' · 过期 ' + fmtTime(c.expires_at) : ''}{c.has_short ? '' : ' · 无短链，重置后生成'}</div>
  </div>
    <button className="btn small gray" onClick={() => onResetPin(c)}>重置 PIN</button>
    <button className="btn small gray" onClick={() => onRegenQs(c)}>重置 QS</button>
    <Switch checked={c.enabled} onChange={v => onToggle(c, v)} />
    <button className="btn small gray" onClick={() => onDelete(c)}>删除</button>
  </div>;
}

function CredForm({ fileName, onCreate }) {
  const [label, setLabel] = useState(''); const [pin, setPin] = useState('');
  const [max, setMax] = useState(0); const [exp, setExp] = useState(''); const [qs, setQs] = useState(true);
  return <div>
    <div className="formgrid">
      <div><label>备注</label><input style={{ width: '100%' }} value={label} onChange={e => setLabel(e.target.value)} placeholder="如 客户A" /></div>
      <div><label>PIN（六位数字，可空）</label><input style={{ width: '100%' }} value={pin} onChange={e => setPin(e.target.value)} inputMode="numeric" maxLength={6} /></div>
      <div><label>最大次数（0=不限）</label><input style={{ width: '100%' }} type="number" value={max} onChange={e => setMax(e.target.value)} /></div>
      <div><label>过期时间（可空）</label><input style={{ width: '100%' }} type="datetime-local" value={exp} onChange={e => setExp(e.target.value)} /></div>
    </div>
    <label className="check"><input type="checkbox" checked={qs} onChange={e => setQs(e.target.checked)} />生成 QS 密钥（短链打开直达）</label>
    <button className="btn small" onClick={() => onCreate({ file_name: fileName, label, pin, generate_qs: qs, max_uses: +max || 0, expires_at: exp ? new Date(exp).toISOString() : null }, pin)}>创建访问限制</button>
    <span className="sub"> 创建后立即展示可复制的访问串，之后不能再查看明文。</span>
  </div>;
}

export default function App() {
  const [settings, setSettings] = useState({});
  const [sites, setSites] = useState([]);
  const [search, setSearch] = useState('');
  const [cur, setCur] = useState(null);
  const [tab, setTab] = useState('files');
  const [expanded, setExpanded] = useState('');
  const [modal, setModal] = useState(null);
  const [toastMsg, setToastMsg] = useState('');
  const [drawer, setDrawer] = useState(false);
  const [themePref, setThemePref] = useState(localStorage.getItem('sh-theme') || 'auto');
  const [logs, setLogs] = useState(null);
  const [logPage, setLogPage] = useState(1);
  const [logSuccess, setLogSuccess] = useState('');
  const [tokens, setTokens] = useState([]);
  const [audit, setAudit] = useState([]);
  const [dropOver, setDropOver] = useState(false);
  const fileInput = useRef(null);
  const toastTimer = useRef(null);
  const sensors = useSensors(useSensor(PointerSensor, { activationConstraint: { distance: 6 } }));

  const toast = useCallback(m => {
    setToastMsg(m); clearTimeout(toastTimer.current);
    toastTimer.current = setTimeout(() => setToastMsg(''), 2400);
  }, []);
  const copyText = useCallback(async t => {
    try { await navigator.clipboard.writeText(t); }
    catch { const ta = document.createElement('textarea'); ta.value = t; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove(); }
    toast('已复制');
  }, [toast]);
  const publicBase = () => (settings.public_base_url || location.origin.replace(/:\d+$/, '')).replace(/\/$/, '');
  const publicURL = slug => publicBase() + '/' + slug + '/';

  const loadSettings = useCallback(async () => {
    const s = await api('GET', '/api/settings'); setSettings(s);
    document.title = s.admin_title || '静态资源托管';
    return s;
  }, []);
  const loadSites = useCallback(async () => {
    const list = await api('GET', '/api/sites');
    const order = JSON.parse(localStorage.getItem('sh-order') || '[]');
    list.sort((a, b) => {
      const ia = order.indexOf(a.id), ib = order.indexOf(b.id);
      return (ia < 0 ? 1e9 : ia) - (ib < 0 ? 1e9 : ib) || new Date(b.created_at) - new Date(a.created_at);
    });
    setSites(list);
  }, []);
  const openDetail = useCallback(async (id, t) => {
    const d = await api('GET', '/api/sites/' + id);
    setCur(d); if (t) setTab(t); window.scrollTo(0, 0);
  }, []);
  const refreshDetail = useCallback(async () => { if (cur) await openDetail(cur.site.id); }, [cur, openDetail]);

  useEffect(() => { (async () => { try { await loadSettings(); await loadSites(); } catch (e) { toast(e.message); } })(); }, []);
  useEffect(() => {
    const mq = matchMedia('(prefers-color-scheme: dark)');
    const apply = () => {
      const dark = themePref === 'dark' || (themePref === 'auto' && mq.matches);
      document.documentElement.dataset.theme = dark ? 'dark' : 'light';
    };
    apply(); mq.addEventListener('change', apply);
    return () => mq.removeEventListener('change', apply);
  }, [themePref]);
  const cycleTheme = () => {
    const order = ['auto', 'light', 'dark'];
    const next = order[(order.indexOf(themePref) + 1) % 3];
    localStorage.setItem('sh-theme', next); setThemePref(next);
  };

  const confirmDlg = (title, msg, okText = '确定', danger = false) => new Promise(res => {
    setModal(<div><h3>{title}</h3><p className="sub" style={{ fontSize: 14 }}>{msg}</p>
      <div className="acts"><button className="btn gray" onClick={() => { setModal(null); res(false); }}>取消</button>
        <button className={'btn' + (danger ? ' danger' : '')} onClick={() => { setModal(null); res(true); }}>{okText}</button></div></div>);
  });
  const promptDlg = (title, placeholder = '', inputMode = '') => new Promise(res => {
    let val = '';
    setModal(<div><h3>{title}</h3>
      <input style={{ width: '100%' }} placeholder={placeholder} inputMode={inputMode} autoFocus onChange={e => val = e.target.value} />
      <div className="acts"><button className="btn gray" onClick={() => { setModal(null); res(null); }}>取消</button>
        <button className="btn" onClick={() => { setModal(null); res(val.trim()); }}>确定</button></div></div>);
  });

  const showAccess = (result, pinPlain) => {
    const base = publicBase(), blocks = [];
    const add = (title, text) => blocks.push({ title, text });
    if (result.short_path && result.qs_key) add('短链（打开直达）', base + result.short_path);
    if (result.short_path && pinPlain) add('短链 + PIN', base + result.short_path + '\nPIN：' + pinPlain);
    if (result.qs_key) add('完整链接（带文件名）', base + result.target_path + '?k=' + result.qs_key);
    if (pinPlain && !result.short_path) add('链接 + PIN', base + result.target_path + '\nPIN：' + pinPlain);
    if (result.qs_key) add('QS 密钥', result.qs_key);
    setModal(<div><h3>访问串已生成</h3>
      <p className="sub" style={{ fontSize: 13 }}>明文只展示这一次，关掉后不能再查看，需要时重置即可。旧访问串已失效。</p>
      {blocks.map((b, i) => <div key={i}><label>{b.title}</label><div className="accessbox">{b.text}</div>
        <button className="btn small" onClick={() => copyText(b.text)}>复制</button></div>)}
      <div className="acts"><button className="btn" onClick={() => setModal(null)}>完成</button></div></div>);
  };

  const credHandlers = {
    onResetPin: async c => {
      const pin = await promptDlg('重置 PIN', '六位数字', 'numeric'); if (!pin) return;
      try { const d = await api('PUT', `/api/sites/${cur.site.id}/credentials/${c.id}`, { pin }); await refreshDetail(); showAccess(d, pin); }
      catch (e) { toast(e.message); }
    },
    onRegenQs: async c => {
      if (!await confirmDlg('重置 QS', '旧 QS 密钥和旧短链将立即失效', '重置')) return;
      try { const d = await api('PUT', `/api/sites/${cur.site.id}/credentials/${c.id}`, { generate_qs: true }); await refreshDetail(); showAccess(d, ''); }
      catch (e) { toast(e.message); }
    },
    onToggle: async (c, v) => {
      try { await api('PUT', `/api/sites/${cur.site.id}/credentials/${c.id}`, { enabled: v, expires_at: c.expires_at || null }); toast(v ? '已启用' : '已停用'); refreshDetail(); }
      catch (e) { toast(e.message); }
    },
    onDelete: async c => {
      if (!await confirmDlg('删除访问限制', '确定删除这条访问限制？', '删除', true)) return;
      try { await api('DELETE', `/api/sites/${cur.site.id}/credentials/${c.id}`); toast('已删除'); refreshDetail(); }
      catch (e) { toast(e.message); }
    },
  };
  const createCred = async (body, pin) => {
    try { const d = await api('POST', `/api/sites/${cur.site.id}/credentials`, body); await refreshDetail(); showAccess(d, pin); }
    catch (e) { toast(e.message); }
  };
  const toggleSite = async (site, v) => {
    try {
      await api('PUT', '/api/sites/' + site.id, { enabled: v });
      toast(v ? '已启用' : '已停用');
      if (cur && cur.site.id === site.id) refreshDetail(); else loadSites();
    } catch (e) { toast(e.message); }
  };

  const onDragEnd = e => {
    const { active, over } = e;
    if (!over || active.id === over.id) return;
    const ids = sites.map(s => s.id);
    const next = arrayMove(ids, ids.indexOf(active.id), ids.indexOf(over.id));
    localStorage.setItem('sh-order', JSON.stringify(next));
    setSites(next.map(id => sites.find(s => s.id === id)));
  };

  const newSite = () => {
    let slug = '', title = '', mode = 'protected', entry = 'index.html';
    setModal(<div><h3>新建分享</h3>
      <label>路径 slug（小写字母/数字/连字符）</label><input style={{ width: '100%' }} placeholder="如 client-a" onChange={e => slug = e.target.value} />
      <label>标题</label><input style={{ width: '100%' }} onChange={e => title = e.target.value} />
      <label>模式</label><select style={{ width: '100%' }} defaultValue="protected" onChange={e => mode = e.target.value}>
        <option value="protected">受保护（PIN / QS 密钥）</option><option value="public">公开</option></select>
      <label>入口文件</label><input style={{ width: '100%' }} defaultValue="index.html" onChange={e => entry = e.target.value} />
      <div className="acts"><button className="btn gray" onClick={() => setModal(null)}>取消</button>
        <button className="btn" onClick={async () => {
          try { const s = await api('POST', '/api/sites', { slug, title, mode, entry_file: entry }); setModal(null); toast('已创建'); await loadSites(); openDetail(s.id, 'files'); }
          catch (e) { toast(e.message); }
        }}>创建</button></div></div>);
  };

  const uploadFiles = async list => {
    for (const file of list) {
      const fd = new FormData(); fd.append('file', file);
      const r = await fetch(`/api/sites/${cur.site.id}/files`, { method: 'POST', body: fd });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) { toast(file.name + '：' + (d.error || r.status)); return; }
    }
    toast('上传完成'); refreshDetail();
  };
  const pasteText = () => {
    let name = '', content = '';
    setModal(<div><h3>粘贴文本建文件</h3>
      <label>文件名</label><input style={{ width: '100%' }} placeholder="如 note.html" onChange={e => name = e.target.value} />
      <label>内容</label><textarea rows={9} style={{ width: '100%' }} onChange={e => content = e.target.value} />
      <div className="acts"><button className="btn gray" onClick={() => setModal(null)}>取消</button>
        <button className="btn" onClick={async () => {
          try { await api('POST', `/api/sites/${cur.site.id}/files/text`, { name, content }); setModal(null); toast('已保存'); refreshDetail(); }
          catch (e) { toast(e.message); }
        }}>保存</button></div></div>);
  };
  const showVersions = async name => {
    const vs = await api('GET', `/api/sites/${cur.site.id}/versions?name=` + encodeURIComponent(name));
    setModal(<div><h3>{name} 的历史版本</h3>
      {vs.length ? vs.map(v => <div className="row" key={v.id}><div className="grow">
        <div className="name">{fmtTime(v.created_at)}</div><div className="sub">{fmtSize(v.size)}</div></div>
        <button className="btn small gray" onClick={async () => {
          await api('POST', `/api/sites/${cur.site.id}/versions/rollback`, { version_id: v.id });
          setModal(null); toast('已回滚'); refreshDetail();
        }}>回滚到此版</button></div>) : <div className="empty">暂无历史版本</div>}
      <div className="acts"><button className="btn" onClick={() => setModal(null)}>关闭</button></div></div>);
  };

  const loadLogs = useCallback(async () => {
    if (!cur) return;
    const d = await api('GET', `/api/logs?site_id=${cur.site.id}&success=${logSuccess}&page=${logPage}&page_size=30`);
    setLogs(d);
  }, [cur, logPage, logSuccess]);
  useEffect(() => { if (cur && tab === 'logs') loadLogs().catch(e => toast(e.message)); }, [cur, tab, loadLogs]);

  const openDrawer = async () => {
    setDrawer(true);
    try {
      await loadSettings();
      setTokens(await api('GET', '/api/mcp-tokens'));
      setAudit(await api('GET', '/api/audit'));
    } catch (e) { toast(e.message); }
  };

  const filtered = sites.filter(s => !search || (s.title + ' ' + s.slug).toLowerCase().includes(search.toLowerCase()));
  const s = cur?.site, files = cur?.files || [], creds = cur?.credentials || [];

  return <div>
    <header><div className="hwrap">
      <div className="logo">S</div><h1>{settings.admin_title || '静态资源托管'}</h1>
      <motion.button whileTap={{ scale: .88 }} className="iconbtn" onClick={cycleTheme}
        title={'主题：' + { auto: '跟随系统', light: '浅色', dark: '深色' }[themePref]}>
        {themePref === 'auto' ? '◐' : themePref === 'dark' ? '☾' : '☀'}</motion.button>
      <motion.button whileTap={{ scale: .88 }} className="iconbtn" onClick={openDrawer} title="设置">⚙</motion.button>
    </div></header>
    <main>
      {!cur && <section>
        <div className="toolbar">
          <input className="search" placeholder="搜索分享…" value={search} onChange={e => setSearch(e.target.value)} />
          <motion.button whileTap={{ scale: .94 }} className="btn" onClick={newSite}>＋ 新建分享</motion.button>
        </div>
        <DndContext sensors={sensors} collisionDetection={closestCenter} onDragEnd={onDragEnd}>
          <SortableContext items={filtered.map(x => x.id)} strategy={rectSortingStrategy}>
            <div className="grid"><AnimatePresence>
              {filtered.map(site => <SortableCard key={site.id} site={site} publicURL={publicURL}
                onOpen={id => openDetail(id, 'files')} onCopy={copyText} onToggle={toggleSite} />)}
            </AnimatePresence></div>
          </SortableContext>
        </DndContext>
        {!filtered.length && <div className="empty"><div className="big">🗂</div>还没有分享，点右上角新建一个</div>}
      </section>}

      {cur && <motion.section initial={{ opacity: 0, y: 14 }} animate={{ opacity: 1, y: 0 }} transition={spring}>
        <button className="back" onClick={() => { setCur(null); loadSites(); }}>‹ 返回</button>
        <DetailHead key={s.id + s.updated_at} site={s} files={files} publicURL={publicURL}
          onCopy={copyText} onToggle={toggleSite}
          onSave={async body => { try { await api('PUT', '/api/sites/' + s.id, body); toast('已保存'); refreshDetail(); } catch (e) { toast(e.message); } }}
          onDelete={async () => {
            if (!await confirmDlg('删除空间', '删除整个空间及全部文件/访问限制？不可恢复', '删除', true)) return;
            await api('DELETE', '/api/sites/' + s.id); toast('已删除'); setCur(null); loadSites();
          }} />
        <nav className="tabs">
          {[['files', '文件'], ['links', '访问链接'], ['logs', '访问日志']].map(([k, label]) =>
            <button key={k} className={tab === k ? 'on' : ''} onClick={() => { setTab(k); setLogPage(1); }}>{label}</button>)}
        </nav>
        <AnimatePresence mode="wait">
          <motion.div key={tab} initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -6 }} transition={{ duration: .22 }}>
            {tab === 'files' && <div className="panel">
              <div className={'drop' + (dropOver ? ' over' : '')}
                onDragOver={e => { e.preventDefault(); setDropOver(true); }}
                onDragLeave={() => setDropOver(false)}
                onDrop={e => { e.preventDefault(); setDropOver(false); uploadFiles(e.dataTransfer.files); }}>
                拖文件到这里上传，或 <button className="btn small gray" onClick={() => fileInput.current.click()}>选择文件</button>{' '}
                <button className="btn small gray" onClick={pasteText}>粘贴文本</button></div>
              {files.length ? files.map(f => {
                const fc = creds.filter(c => c.file_name === f.name);
                const open = expanded === f.name;
                return <div key={f.name}>
                  <div className="row"><div className="grow">
                    <div className="name">{f.name} {f.name === s.entry_file && <span className="badge public">入口</span>}
                      {fc.length > 0 && <span className="badge protected">🔒 单独限制 ×{fc.length}</span>}</div>
                    <div className="sub">{fmtSize(f.size)} · {f.mime || ''} · 更新 {fmtTime(f.updated_at)}</div></div>
                    <button className="btn small gray" onClick={() => copyText(publicBase() + '/' + s.slug + '/' + f.name.split('/').map(encodeURIComponent).join('/'))}>复制链接</button>
                    <button className="btn small" onClick={() => setExpanded(open ? '' : f.name)}>{open ? '收起' : '访问限制'}</button>
                    <button className="btn small gray" onClick={() => showVersions(f.name)}>版本</button>
                    <button className="btn small gray" onClick={async () => {
                      if (!await confirmDlg('删除文件', `确定删除 ${f.name}？它的单独访问限制也会一并删除。`, '删除', true)) return;
                      await api('DELETE', `/api/sites/${s.id}/files?name=` + encodeURIComponent(f.name)); toast('已删除'); refreshDetail();
                    }}>删除</button>
                  </div>
                  <AnimatePresence>{open && <motion.div className="expand" initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} exit={{ height: 0, opacity: 0 }} transition={spring} style={{ overflow: 'hidden' }}>
                    <h4>「{f.name}」的访问限制（设了就以它为准，不叠加空间限制）</h4>
                    {fc.length ? fc.map(c => <CredRow key={c.id} c={c} {...credHandlers} />)
                      : <div className="sub" style={{ marginBottom: 8 }}>还没有单独限制，当前按空间模式走。</div>}
                    <CredForm fileName={f.name} onCreate={createCred} />
                  </motion.div>}</AnimatePresence>
                </div>;
              }) : <div className="empty">还没有文件，先上传一个</div>}
            </div>}
            {tab === 'links' && <div className="panel">
              <div className="expand" style={{ border: 0 }}>
                <h4>空间级访问限制（管整个空间；单独设了限制的文件不走这里）</h4>
                <CredForm fileName="" onCreate={createCred} />
              </div>
              {creds.filter(c => !c.file_name).length
                ? creds.filter(c => !c.file_name).map(c => <CredRow key={c.id} c={c} {...credHandlers} />)
                : <div className="empty">还没有空间级访问限制</div>}
            </div>}
            {tab === 'logs' && <div className="panel">
              <div className="row"><div className="grow"><b>访问日志</b><div className="sub">只记受保护访问，公开访问不记</div></div>
                <select value={logSuccess} onChange={e => { setLogSuccess(e.target.value); setLogPage(1); }}>
                  <option value="">全部</option><option value="1">成功</option><option value="0">失败</option></select>
                <button className="btn small gray" onClick={() => location.href = `/api/logs/export.csv?site_id=${s.id}&success=${logSuccess}`}>导出 CSV</button>
                <button className="btn small gray" onClick={async () => {
                  const days = await promptDlg('清理访问日志', '保留最近多少天', 'numeric'); if (days === null) return;
                  const d = await api('POST', '/api/logs/cleanup', { days: +days }); toast('已清理 ' + d.deleted + ' 条'); loadLogs();
                }}>清理</button></div>
              {!logs ? <div className="empty">加载中…</div> : <>
                {logs.logs?.length ? <table><thead><tr><th>时间</th><th>文件</th><th>凭证</th><th>结果</th><th>IP</th></tr></thead>
                  <tbody>{logs.logs.map((l, i) => <tr key={i}><td>{fmtTime(l.ts)}</td><td>{l.file_path}</td>
                    <td>{l.credential_label || '—'} · {l.method}</td>
                    <td className={l.success ? 'ok' : 'bad'}>{l.success ? '成功' : (l.reason || '失败')}</td><td>{l.ip}</td></tr>)}</tbody></table>
                  : <div className="empty">暂无记录</div>}
                <div className="pager">
                  <button className="btn small gray" disabled={logPage <= 1} onClick={() => setLogPage(logPage - 1)}>上一页</button>
                  <span>第 {logPage} 页 · 共 {logs.total} 条</span>
                  <button className="btn small gray" disabled={logPage * 30 >= logs.total} onClick={() => setLogPage(logPage + 1)}>下一页</button>
                </div></>}
            </div>}
          </motion.div>
        </AnimatePresence>
      </motion.section>}
    </main>

    <div className={'scrim' + (drawer ? ' show' : '')} onClick={() => setDrawer(false)} />
    <aside className={'drawer' + (drawer ? ' show' : '')}>
      <SettingsDrawer settings={settings} tokens={tokens} audit={audit} toast={toast} copyText={copyText}
        confirmDlg={confirmDlg} onClose={() => setDrawer(false)}
        onSaved={async () => { await loadSettings(); if (!cur) loadSites(); }}
        onTokensChanged={openDrawer} setModal={setModal} />
    </aside>

    <AnimatePresence>{modal && <motion.div className="modal-overlay show" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}
      onClick={e => { if (e.target === e.currentTarget) setModal(null); }}>
      <motion.div className="modal" initial={{ y: 48, scale: .98, opacity: 0 }} animate={{ y: 0, scale: 1, opacity: 1 }} exit={{ y: 32, opacity: 0 }} transition={spring}>
        {modal}
      </motion.div></motion.div>}</AnimatePresence>
    <div className={'toast' + (toastMsg ? ' show' : '')}>{toastMsg}</div>
    <input type="file" ref={fileInput} multiple style={{ display: 'none' }}
      onChange={e => { uploadFiles(e.target.files); e.target.value = ''; }} />
  </div>;
}

function DetailHead({ site: s, files, publicURL, onCopy, onToggle, onSave, onDelete }) {
  const [title, setTitle] = useState(s.title || '');
  const [mode, setMode] = useState(s.mode);
  const [entry, setEntry] = useState(s.entry_file);
  const [exp, setExp] = useState(s.expires_at ? s.expires_at.slice(0, 16) : '');
  return <div className="detail-head">
    <h2>{s.title || s.slug} <span className={'badge ' + s.mode}>{s.mode === 'protected' ? '🔒 受保护' : '公开'}</span>
      {!s.enabled && <span className="badge off">已停用</span>}</h2>
    <div className="slug">{publicURL(s.slug)} · 入口 {s.entry_file}</div>
    <div className="formgrid">
      <div><label>标题</label><input style={{ width: '100%' }} value={title} onChange={e => setTitle(e.target.value)} /></div>
      <div><label>模式</label><select style={{ width: '100%' }} value={mode} onChange={e => setMode(e.target.value)}>
        <option value="protected">受保护</option><option value="public">公开</option></select></div>
      <div><label>入口文件</label><select style={{ width: '100%' }} value={entry} onChange={e => setEntry(e.target.value)}>
        {(files.length ? files.map(f => f.name) : [s.entry_file]).map(n => <option key={n}>{n}</option>)}</select></div>
      <div><label>空间过期（可空）</label><input style={{ width: '100%' }} type="datetime-local" value={exp} onChange={e => setExp(e.target.value)} /></div>
    </div>
    <div style={{ display: 'flex', gap: 8, marginTop: 14, flexWrap: 'wrap', alignItems: 'center' }}>
      <button className="btn small" onClick={() => onSave({ title, mode, entry_file: entry, expires_set: true, expires_at: exp ? new Date(exp).toISOString() : null })}>保存</button>
      <button className="btn small gray" onClick={() => onCopy(publicURL(s.slug))}>复制空间链接</button>
      <Switch checked={s.enabled} onChange={v => onToggle(s, v)} /><span className="sub">启用</span>
      <span style={{ flex: 1 }} />
      <button className="btn small danger" onClick={onDelete}>删除空间</button>
    </div>
  </div>;
}

function SettingsDrawer({ settings, tokens, audit, toast, copyText, confirmDlg, onClose, onSaved, onTokensChanged, setModal }) {
  const [title, setTitle] = useState(''); const [base, setBase] = useState('');
  const [exts, setExts] = useState(''); const [maxMb, setMaxMb] = useState(0); const [session, setSession] = useState(0);
  const [tokLabel, setTokLabel] = useState(''); const [tokScope, setTokScope] = useState('read');
  useEffect(() => {
    setTitle(settings.admin_title || ''); setBase(settings.public_base_url || '');
    setExts((settings.allowed_exts || []).join(',')); setMaxMb(settings.max_upload_mb || 0); setSession(settings.session_hours || 0);
  }, [settings]);
  return <div>
    <div style={{ display: 'flex', alignItems: 'center' }}><h3 style={{ flex: 1 }}>设置</h3>
      <button className="iconbtn" onClick={onClose}>✕</button></div>
    <label>管理端名称</label><input style={{ width: '100%' }} value={title} onChange={e => setTitle(e.target.value)} />
    <label>公开基础 URL（拼访问链接用，如 https://static.example.com）</label>
    <input style={{ width: '100%' }} value={base} onChange={e => setBase(e.target.value)} placeholder="留空则用当前域名推导" />
    <label>扩展名白名单（逗号分隔）</label><input style={{ width: '100%' }} value={exts} onChange={e => setExts(e.target.value)} />
    <div className="formgrid">
      <div><label>单文件上限 MB</label><input style={{ width: '100%' }} type="number" value={maxMb} onChange={e => setMaxMb(e.target.value)} /></div>
      <div><label>会话时长（小时）</label><input style={{ width: '100%' }} type="number" value={session} onChange={e => setSession(e.target.value)} /></div>
    </div>
    <div style={{ marginTop: 16 }}><button className="btn" style={{ width: '100%' }} onClick={async () => {
      try {
        await api('PUT', '/api/settings', { admin_title: title, public_base_url: base, allowed_exts: exts.split(','), max_upload_mb: +maxMb, session_hours: +session });
        toast('已保存'); onSaved();
      } catch (e) { toast(e.message); }
    }}>保存设置</button></div>
    <h3>MCP Token</h3>
    {tokens.length ? tokens.map(t => <div className="row" key={t.id}><div className="grow">
      <div className="name">{t.label || '未命名'} <span className="badge">{t.scope === 'write' ? '读写' : '只读'}</span></div>
      <div className="sub">创建 {fmtTime(t.created_at)} · 最近使用 {fmtTime(t.last_used_at)}</div></div>
      <button className="btn small gray" onClick={async () => {
        if (!await confirmDlg('吊销 Token', '吊销后该 Token 立即失效', '吊销', true)) return;
        await api('DELETE', '/api/mcp-tokens/' + t.id); onTokensChanged();
      }}>吊销</button></div>) : <div className="sub">暂无 Token</div>}
    <div className="formgrid">
      <div><label>备注</label><input style={{ width: '100%' }} value={tokLabel} onChange={e => setTokLabel(e.target.value)} /></div>
      <div><label>权限</label><select style={{ width: '100%' }} value={tokScope} onChange={e => setTokScope(e.target.value)}>
        <option value="read">只读</option><option value="write">读写</option></select></div>
    </div>
    <div style={{ marginTop: 12 }}><button className="btn gray" style={{ width: '100%' }} onClick={async () => {
      try {
        const d = await api('POST', '/api/mcp-tokens', { label: tokLabel, scope: tokScope });
        const cfg = JSON.stringify(d.config_snippet, null, 2);
        setModal(<div><h3>MCP Token 已生成</h3><p className="sub" style={{ fontSize: 13 }}>明文只展示这一次。</p>
          <label>MCP 配置</label><div className="accessbox">{cfg}</div>
          <button className="btn small" onClick={() => copyText(cfg)}>复制配置</button>
          <label>Token</label><div className="accessbox">{d.token}</div>
          <button className="btn small gray" onClick={() => copyText(d.token)}>复制 Token</button>
          <div className="acts"><button className="btn" onClick={() => setModal(null)}>完成</button></div></div>);
        onTokensChanged();
      } catch (e) { toast(e.message); }
    }}>生成 Token</button></div>
    <h3>审计日志</h3>
    <div className="sub">{audit.length ? audit.slice(0, 50).map((a, i) =>
      <div key={i} style={{ padding: '5px 0', borderBottom: '1px solid var(--border)' }}>
        {fmtTime(a.ts)} · {a.actor} · {a.action} {a.detail}</div>) : '暂无记录'}</div>
  </div>;
}
