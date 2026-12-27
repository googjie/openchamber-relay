'use strict';
'require view';
'require rpc';
'require ui';
'require poll';

const ru = (document.documentElement.lang || navigator.language).toLowerCase().startsWith('ru');
const t = (r, e) => ru ? r : e;
const text = v => document.createTextNode(String(v));
const el = (tag, attrs, children) => E(tag, attrs || {}, (Array.isArray(children) ? children : [children]).filter(x => x != null).map(x => x instanceof Node ? x : text(x)));
const h = s => el('h3', null, s);
const note = s => el('p', { 'class': 'cbi-section-descr' }, s);
const box = (...children) => el('div', { 'class': 'cbi-section' }, children);
const row = (title, content) => el('div', { 'class': 'cbi-value' }, [
    el('label', { 'class': 'cbi-value-title' }, title), el('div', { 'class': 'cbi-value-field' }, content)
]);
const date = n => new Date(n * 1000).toLocaleDateString();
const age = n => {
    const s = Math.max(0, Math.floor(Date.now() / 1000 - n));
    return Math.floor(s / 3600) + ':' + String(Math.floor(s / 60) % 60).padStart(2, '0') + ':' + String(s % 60).padStart(2, '0');
};
const mb = n => (n / 1048576).toFixed(2) + ' MiB';
const msg = e => ui.addNotification(null, el('p', null, String(e)), 'error');
const calls = {};
for (const method of ['describe','status','service','settings','issue','renew','rename','revoke','backup','restore'])
    calls[method] = rpc.declare({ object:'oc-relay', method:method, params:['payload'], reject:true });
async function call(method, body) {
    const result = await calls[method](JSON.stringify(body || {}));
    if (!result || result.Error) throw new Error(result && result.Error || 'No RPC response');
    return result;
}
function btn(label, fn, style) {
    const b = el('button', { type:'button', 'class':'cbi-button ' + (style || 'cbi-button-action'), style:'margin: 0.2em' }, label);
    b.onclick = async () => {
        b.disabled = true;
        try { await fn(); } catch(e) { msg(e); } finally { b.disabled = false; }
    };
    return b;
}
function field(value, type, attrs) {
    const f = el('input', Object.assign({type:type || 'text', 'class':type==='checkbox' ? '' : 'cbi-input-text'}, attrs));
    if (type === 'checkbox') f.checked = value;
    else if (type !== 'file') f.value = value;
    return f;
}
function select(options) {
    return el('select', {'class':'cbi-input-select'}, options.map(([key,label]) => el('option',{value:key},label)));
}
function table(cols,rows) {
    return el('div',{style:'overflow-x:auto'}, el('table',{'class':'table'}, [
        el('tr',{'class':'tr table-titles'},cols.map(c=>el('th',{'class':'th'},c))),
        ...rows.map(r=>el('tr',{'class':'tr'},r.map(c=>el('td',{'class':'td'},c))))
    ]));
}
function download(name,data,type) {
    const url = URL.createObjectURL(new Blob([data],{type:type || 'text/plain'}));
    const a = el('a',{download:name,href:url});
    document.body.appendChild(a); a.click(); a.remove(); setTimeout(()=>URL.revokeObjectURL(url),30000);
}
const binary = s => Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const cancel = () => btn(t('Закрыть','Close'),()=>ui.hideModal());
const applyStyle = 'cbi-button-positive';
const danger = 'cbi-button-negative';
function passwordField() {
    const p=field('','password',{autocomplete:'new-password',maxlength:128});
    return [p,btn(t('Показать / скрыть','Show / hide'),()=>{p.type=p.type==='password'?'text':'password';})];
}
function randomPassword() {
    return Array.from(crypto.getRandomValues(new Uint8Array(16)),v=>v.toString(16).padStart(2,'0')).join('');
}
function issueForm(d,refresh) {
    const name = field(d ? d.Label : '', 'text', {maxlength:60});
    const fmt = select([['p12','Android · PKCS#12'],['pem','Node.js / WSL · PEM']]);
    const days = field(365,'number',{min:1,max:3650});
    const pass = passwordField();
    pass[0].value = randomPassword();
    const passRow=row(t('Пароль импорта','Import password'),pass);
    const warning=note('');
    fmt.onchange=()=>{
        passRow.hidden=fmt.value!=='p12';
        passRow.style.display=passRow.hidden?'none':'';
        warning.textContent=fmt.value==='p12' ? t('Сохраните пароль отдельно. Архив содержит phone.p12 и relay.json.','Save the password separately. Includes phone.p12 and relay.json.') : t('В архиве есть незашифрованный закрытый ключ host.key. Храните архив в защищённом месте.','The archive contains the unencrypted private key host.key. Store it securely.');
    };
    fmt.onchange();
    ui.showModal(t('Выпуск сертификата','Issue certificate'),[
        row(t('Название','Name'),name),row(t('Формат','Format'),fmt),row(t('Срок в днях','Days'),days),passRow,warning,
        note(t('Закрытый ключ можно скачать только один раз. Прежний сертификат отзовите отдельно после проверки нового.','The private key is available once. Revoke the old certificate separately after testing the replacement.')),
        cancel(),btn(t('Выпустить и скачать','Issue and download'), async()=>{
            const a=await call('issue',{Name:name.value,Format:fmt.value,Days:Number(days.value),Password:fmt.value==='p12'?pass[0].value:'',Replace:d?d.ID:''});
            download('oc-'+fmt.value+'-'+a.ID.slice(0,12)+'.zip',binary(a.Data),'application/zip');
            ui.showModal(t('Сертификат выпущен','Certificate issued'),[
                note(a.ID.slice(0,16)),...(fmt.value==='p12'?[row(t('Пароль импорта','Import password'),pass)]:[]),cancel()
            ]);
            await refresh();
        },applyStyle)
    ]);
}
function backupDialog(restore,refresh) {
    const pass=passwordField(), file=field('','file');
    ui.showModal(restore?t('Восстановление','Restore'):t('Резервная копия','Backup'),[
        note(t('Копия содержит настройки и реестр сертификатов. Ключи в неё не входят. Требуется исходный CA. Пароль от 16 символов.','Includes settings and certificate inventory. Keys are excluded. Keep the original CA. Use at least 16 password characters.')),
        ...(restore?[row(t('Файл','File'),file)]:[]),row(t('Пароль','Password'),pass),cancel(),
        btn(restore?t('Восстановить','Restore'):t('Скачать','Download'),async()=>{
            if(restore){
                if(!file.files[0] || file.files[0].size>220000) throw new Error(t('Выберите файл резервной копии','Select a backup file'));
                if(!confirm(t('Применить настройки, включая домен и правила firewall? Отозванные сертификаты останутся отозванными.','Apply settings including domain and firewall? Revocations are preserved.')))return;
                await call('restore',{Password:pass[0].value,Backup:await file.files[0].text()});
            }else{
                const r=await call('backup',{Password:pass[0].value});
                download('oc-relay-settings.enc',r.Data);
            }
            ui.hideModal();await refresh();
        },applyStyle)
    ]);
}

function settingsForm(s,refresh) {
    const fields={}, rows=[];
    function add(k,label) {
        const type=typeof s[k]==='boolean'?'checkbox':typeof s[k]==='number'?'number':'text';
        fields[k]=field(s[k],type);
        rows.push(row(label,fields[k]));
    }
    add('Boot',t('Автозапуск','Start at boot'));
    add('Host',t('Домен или IPv4','Domain or IPv4'));
    add('Port',t('Внешний порт','Public port'));
    add('Local',t('Локальный порт','Listen port'));
    add('Limit',t('Лимит TCP-соединений','TCP connection limit'));
    rows.push(h(t('Межсетевой экран','Firewall')),note(t('Только IPv4. Меняются правила oc_relay и oc_relay_lan. Для LAN обязательно укажите внешний адрес.','IPv4 only. Applies to oc_relay and oc_relay_lan. The LAN rule requires a specific public address.')));
    add('Wan',t('Перенаправление из WAN','Redirect from WAN'));
    add('Lan',t('Перенаправление из LAN','Redirect from LAN'));
    add('Address',t('Публичный IPv4 для LAN','LAN rule destination IPv4'));
    rows.push(h(t('Сертификат relay','Relay certificate')),note('TLS 1.3 · mTLS · clientAuth'));
    add('Auto',t('Автопродление','Automatic renewal'));
    add('Days',t('Продлевать за (дней)','Renew before expiry (days)'));
    rows.push(btn(t('Сохранить и применить','Save and apply'),async()=>{
        const cfg={};
        for(const [k,f] of Object.entries(fields))cfg[k]=f.type==='checkbox'?f.checked:f.type==='number'?Number(f.value):f.value.trim();
        if((cfg.Host!==s.Host||cfg.Port!==s.Port)&&!confirm(t('Смена домена перевыпустит сертификат relay. При смене адреса или порта обновите relay.url и relay.json на устройствах. Продолжить?','A domain change replaces the relay certificate. Update client URLs and profiles when changing address or port. Continue?')))return;
        if(['Port','Local','Wan','Lan','Address'].some(k=>cfg[k]!==s[k])&&!confirm(t('Подтвердите изменение правил firewall. Проверьте доступ к LuCI из LAN.','Confirm firewall changes. Check LAN access to LuCI.')))return;
        await call('settings',{Config:cfg});await refresh();
        ui.addNotification(null,el('p',null,t('Настройки сохранены','Settings saved')),'info');
    },applyStyle),btn(t('Сбросить','Reset'),refresh));
    return box(...rows);
}
function certs(data,refresh,revoke) {
    const downloadCert=c=>btn(t('Скачать .crt','Download .crt'),()=>download(c.ID.slice(0,12)+'.crt',c.PEM));
    function inspect(d) {
        const label=field(d.Label);
        const actions=[cancel(),downloadCert(d)];
        actions.push(btn(t('Переименовать','Rename'),async()=>{
            await call('rename',{ID:d.ID,Name:label.value});ui.hideModal();await refresh();
        }));
        if(!d.Revoked)actions.push(btn(t('Перевыпустить','Reissue'),()=>issueForm(d,refresh)),btn(t('Отозвать','Revoke'),()=>revoke(d.ID),danger));
        ui.showModal(d.Label,[
            row(t('Название','Label'),label),row('CN',d.Name),row(t('Срок действия','Validity'),date(d.Starts)+' – '+date(d.Expires)),
            row('SHA-256',el('code',{style:'overflow-wrap:anywhere'},d.ID)),...actions
        ]);
    }
    function summary(c){
        return [row('CN',c.Name),row(t('Издатель','Issuer'),c.Issuer),row(t('Действителен до','Expires'),date(c.Expires)),row('SHA-256',el('code',{style:'overflow-wrap:anywhere'},c.ID))];
    }
    const state=d=>d.Revoked?t('Отозван','Revoked'):d.Expires*1000<Date.now()?t('Истёк','Expired'):t('Действует','Valid');
    const rows=data.Devices.slice().sort((a,b)=>a.Label.localeCompare(b.Label)).map(d=>[d.Label,d.ID.slice(0,12),date(d.Expires),state(d),btn(t('Управление','Manage'),()=>inspect(d))]);
    return el('div',null,[
        box(h(t('Клиентские сертификаты','Client certificates')),
            table([t('Название','Name'),'SHA-256',t('Действует до','Expires'),t('Статус','State'),''],rows),
            btn(t('Выпустить сертификат','Issue certificate'),()=>issueForm(null,refresh),applyStyle)),
        box(h(t('Сертификат relay','Relay certificate')),...summary(data.Server),downloadCert(data.Server),
            btn(t('Перевыпустить','Renew'),async()=>{
                if(!confirm(t('Заменить сертификат relay и перезапустить службу?','Replace the server certificate and restart the relay?')))return;
                await call('renew');await refresh();
            })),
        box(h(t('Центр сертификации','Certificate authority')),...summary(data.CA),downloadCert(data.CA)),
        box(h(t('Настройки и реестр устройств','Settings and inventory')),
            note(t('Сохраняйте ключ CA отдельно в защищённом месте.','Keep the CA key backed up offline.')),
            btn(t('Резервная копия','Backup'),()=>backupDialog(false,refresh)),btn(t('Восстановить','Restore'),()=>backupDialog(true,refresh)))
    ]);
}

return view.extend({
    handleSave:null,handleSaveApply:null,handleReset:null,
    load: function(){return Promise.all([call('describe'),call('status')]);},
    render: function(initial){
        if(location.protocol!=='https:')return box(h('OpenChamber Relay'),note(t('Откройте LuCI по HTTPS для управления relay.','Open LuCI over HTTPS to manage the relay.')));
        let [data,state]=initial;
        const panes=[0,1,2,3].map(()=>el('div'));
        const titles=[t('Обзор','Overview'),t('Настройки','Settings'),t('Сертификаты','Certificates'),t('Журнал','Log')];
        const tabs=titles.map((title,i)=>el('li',null,el('a',{href:'#',click:ev=>{ev.preventDefault();show(i);}},title)));
        function show(i){panes.forEach((p,j)=>{p.style.display=i===j?'':'none';tabs[j].className=i===j?'cbi-tab':'cbi-tab-disabled';});}
        const logs=el('pre',{style:'overflow:auto;max-height:32em;white-space:pre-wrap'});
        const auto=field(true,'checkbox'), filter=field(''),level=select([['',t('Все','All')],['WARN',t('Предупреждения','Warnings')],['INFO',t('События','Events')]]);
        function showLogs(){
            logs.textContent=((state.Stats||{}).Events||[]).filter(l=>l.includes(level.value)&&l.toLowerCase().includes(filter.value.toLowerCase())).reverse().join('\n');
        }
        filter.oninput=level.onchange=showLogs;
        panes[3].appendChild(box(h(t('События с запуска службы · UTC','Recent events since start · UTC')),row(t('Автообновление','Auto refresh'),auto),row(t('Фильтр','Filter'),[level,filter]),logs,btn(t('Обновить','Refresh'),async()=>{await update();showLogs();}),btn(t('Скачать журнал','Download log'),()=>download('oc-relay.log',logs.textContent))));
        async function revoke(id){
            if(!confirm(t('Безвозвратно отозвать сертификат и закрыть его соединения?','Permanently revoke this certificate and disconnect it?')))return;
            await call('revoke',{ID:id});ui.hideModal();await refresh();
        }
        async function service(action){
            if(action!=='start'&&!confirm(t('Активные соединения прервутся. Продолжить?','Active connections will close. Continue?')))return;
            await call('service',{Action:action});await update();
        }
        function overview(){
            const s=state.Stats,c=data.Config,peers=s?s.Peers||[]:[];
            const label=p=>data.Devices.find(d=>d.ID===p.ID);
            const rows=peers.map(p=>[(label(p)||{}).Label||p.Name,p.IP,p.Role,p.Server.slice(0,12),age(p.Since),label(p)?'':btn(t('Отозвать','Revoke'),()=>revoke(p.ID),danger)]);
            const count=role=>peers.filter(p=>p.Role===role).length;
            panes[0].replaceChildren(box(h(state.Running?t('● Служба запущена','● Running'):t('○ Служба остановлена','○ Stopped')),
                row(t('Адрес','Endpoint'),'wss://'+c.Host+(c.Port===443?'':':'+c.Port)+'/ws'),
                row(t('Автозапуск','Start at boot'),state.Boot?t('Да','Yes'):t('Нет','No')),
                ...(s?[row(t('Время работы','Uptime'),age(s.Since)),row(t('Память Go','Go heap'),mb(s.Memory))]:[]),
                ...(state.Running?[btn(t('Перезапустить','Restart'),()=>service('restart')),btn(t('Остановить','Stop'),()=>service('stop'),danger)]:[btn(t('Запустить','Start'),()=>service('start'),applyStyle)])),
                box(h(t('Активные соединения','Active connections')+' · '+peers.length),
                    table([t('Сертификат','Certificate'),'IP',t('Роль','Role'),'Server ID',t('Время','Time'),''],rows)),
                box(h(t('Статистика','Statistics')),
                    row(t('Серверы / клиенты / сессии','Hosts / clients / sessions'),[count('host-control'),count('client'),count('host-data')].join(' / ')),
                    ...(s?[row(t('К серверу / к клиенту','To host / to client'),mb(s.ToHost)+' / '+mb(s.ToClient)),row(t('Ошибки подключений','Connection errors'),s.Rejected)]:[])));
            if(auto.checked)showLogs();
        }
        function config(){panes[1].replaceChildren(settingsForm(data.Config,refresh));panes[2].replaceChildren(certs(data,refresh,revoke));}
        async function update(){state=await call('status');overview();}
        async function refresh(){data=await call('describe');config();await update();}
        config();overview();show(0);poll.add(update,5);
        return el('div',null,[el('h2',null,'OpenChamber Relay'),el('ul',{'class':'cbi-tabmenu'},tabs),...panes]);
    }
});
