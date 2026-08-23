package core

import (
	"html/template"
	"net/http"
	"time"
)

func handleTeamPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	tmpl := template.Must(template.New("team").Parse(teamManagementHTML))
	tmpl.Execute(w, struct {
		Version   string
		Timestamp string
	}{
		Version:   Version,
		Timestamp: time.Now().Format(time.RFC3339),
	})
}

func registerTeamUI(mux *http.ServeMux) {
	mux.HandleFunc("/team", handleTeamPage)
	mux.HandleFunc("/team/", handleTeamPage)
}

const teamManagementHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Team Management - Alfannan Enterprise</title>
<style>
*{margin:0;padding:0;box-sizing:border-box;font-family:'Segoe UI',system-ui,-apple-system,sans-serif}
body{background:#0a0e17;color:#e0e6f0;min-height:100vh}
.topbar{background:linear-gradient(135deg,#0d1520,#162033);border-bottom:1px solid #1e3050;padding:12px 30px;display:flex;align-items:center;justify-content:space-between}
.topbar h1{font-size:18px;font-weight:700;background:linear-gradient(90deg,#00d4ff,#0099ff);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.topbar .nav-links a{color:#7a9aba;text-decoration:none;margin-left:18px;font-size:13px}
.topbar .nav-links a:hover{color:#00d4ff}
.container{max-width:1400px;margin:0 auto;padding:24px 30px}
.tabs{display:flex;gap:2px;background:#0d1520;border-bottom:1px solid #1e3050;margin-bottom:20px}
.tabs button{padding:10px 18px;font-size:13px;color:#7a9aba;background:none;border:none;border-bottom:2px solid transparent;cursor:pointer}
.tabs button.active{color:#00d4ff;border-bottom-color:#00d4ff}
.tab-content{display:none}
.tab-content.active{display:block}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:16px}
.card{background:linear-gradient(135deg,#111d2b,#0f1825);border:1px solid #1a2a3e;border-radius:12px;padding:20px}
.card h3{font-size:14px;color:#7a9aba;font-weight:600;margin-bottom:10px}
.card table{width:100%;font-size:13px;border-collapse:collapse}
.card td{padding:8px 4px;border-bottom:1px solid #1a2a3e}
.card td:last-child{text-align:right}
.badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600}
.badge.admin{background:#ff446620;color:#ff4466}
.badge.operator{background:#ffaa0020;color:#ffaa00}
.badge.analyst{background:#00d4ff20;color:#00d4ff}
.badge.viewer{background:#5a7a9a20;color:#5a7a9a}
.badge.on{background:#00ff8820;color:#00ff88}
.badge.off{background:#ff446620;color:#ff4466}
.btn{padding:8px 16px;border-radius:6px;border:none;font-size:13px;font-weight:600;cursor:pointer;transition:all .2s}
.btn-primary{background:#00d4ff;color:#0a0e17}
.btn-primary:hover{background:#00bbee}
.btn-sm{padding:4px 10px;font-size:11px}
.btn-danger{background:#ff4466;color:#fff}
.btn-success{background:#00ff88;color:#0a0e17}
.form-row{display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap}
.form-row input,.form-row select{flex:1;min-width:120px;padding:8px 12px;background:#0d1520;border:1px solid #1e3050;border-radius:6px;color:#e0e6f0;font-size:13px}
.form-row input:focus{border-color:#00d4ff;outline:none}
.empty{color:#4a6a8a;font-size:13px;padding:20px;text-align:center}
.flash{padding:10px 16px;border-radius:6px;margin-bottom:12px;font-size:13px;display:none}
.flash.success{background:#00ff8820;color:#00ff88;border:1px solid #00ff8840;display:block}
.flash.error{background:#ff446620;color:#ff4466;border:1px solid #ff446640;display:block}
</style>
</head>
<body>
<div class="topbar">
  <h1>⬡ Team Management</h1>
  <div class="nav-links">
    <a href="/dashboard">Dashboard</a>
    <a href="/settings">Settings</a>
  </div>
</div>
<div class="container">
  <div class="flash" id="flash"></div>
  <div class="tabs" id="tab-bar">
    <button class="active" data-tab="members">Members</button>
    <button data-tab="projects">Projects</button>
    <button data-tab="schedules">Schedules</button>
    <button data-tab="webhooks">Webhooks</button>
    <button data-tab="integrations">Integrations</button>
  </div>

  <!-- Members Tab -->
  <div class="tab-content active" id="tab-members">
    <div class="grid">
      <div class="card">
        <h3>Team Members</h3>
        <div class="form-row">
          <input type="text" id="invite-email" placeholder="Email to invite">
          <select id="invite-role">
            <option value="viewer">Viewer</option>
            <option value="analyst">Analyst</option>
            <option value="operator" selected>Operator</option>
            <option value="admin">Admin</option>
          </select>
          <button class="btn btn-primary" onclick="inviteMember()">Invite</button>
        </div>
        <table id="members-table"><tr><td colspan="2" class="empty">Loading...</td></tr></table>
      </div>
      <div class="card">
        <h3>Activity Log</h3>
        <div id="activity-log" style="max-height:400px;overflow-y:auto">
          <div class="empty">Loading...</div>
        </div>
      </div>
    </div>
  </div>

  <!-- Projects Tab -->
  <div class="tab-content" id="tab-projects">
    <div class="card">
      <h3>Projects</h3>
      <div class="form-row">
        <input type="text" id="project-name" placeholder="Project name">
        <input type="text" id="project-target" placeholder="Target URL/IP">
        <input type="text" id="project-tags" placeholder="Tags (comma separated)">
        <button class="btn btn-primary" onclick="createProject()">Create</button>
      </div>
      <table id="projects-table"><tr><td colspan="3" class="empty">Loading...</td></tr></table>
    </div>
  </div>

  <!-- Schedules Tab -->
  <div class="tab-content" id="tab-schedules">
    <div class="card">
      <h3>Scan Schedules</h3>
      <div class="form-row">
        <input type="text" id="sched-project" placeholder="Project ID">
        <select id="sched-interval">
          <option value="hourly">Hourly</option>
          <option value="daily" selected>Daily</option>
          <option value="weekly">Weekly</option>
          <option value="monthly">Monthly</option>
        </select>
        <select id="sched-type">
          <option value="quick">Quick</option>
          <option value="deep" selected>Deep</option>
          <option value="full">Full</option>
        </select>
        <input type="text" id="sched-target" placeholder="Target URL">
        <button class="btn btn-primary" onclick="createSchedule()">Add</button>
      </div>
      <table id="schedules-table"><tr><td colspan="4" class="empty">Loading...</td></tr></table>
    </div>
  </div>

  <!-- Webhooks Tab -->
  <div class="tab-content" id="tab-webhooks">
    <div class="card">
      <h3>Webhooks</h3>
      <div class="form-row">
        <input type="text" id="wh-name" placeholder="Name">
        <input type="url" id="wh-url" placeholder="https://hook.example.com/...">
        <input type="text" id="wh-secret" placeholder="Secret (optional)">
        <input type="text" id="wh-events" placeholder="Events: scan.complete,vuln.found">
        <button class="btn btn-primary" onclick="createWebhook()">Add</button>
      </div>
      <table id="webhooks-table"><tr><td colspan="3" class="empty">Loading...</td></tr></table>
    </div>
  </div>

  <!-- Integrations Tab -->
  <div class="tab-content" id="tab-integrations">
    <div class="grid">
      <div class="card">
        <h3>Jira</h3>
        <div class="form-row"><input type="url" id="jira-url" placeholder="https://your-domain.atlassian.net"></div>
        <div class="form-row"><input type="text" id="jira-user" placeholder="Username/Email"></div>
        <div class="form-row"><input type="password" id="jira-token" placeholder="API Token"></div>
        <div class="form-row"><input type="text" id="jira-project" placeholder="Project Key (e.g. SEC)"></div>
        <div class="form-row"><button class="btn btn-success" onclick="configureJira()">Configure</button></div>
        <div id="jira-status" class="empty">Not configured</div>
      </div>
      <div class="card">
        <h3>ServiceNow</h3>
        <div class="form-row"><input type="url" id="sn-url" placeholder="https://your-instance.service-now.com"></div>
        <div class="form-row"><input type="text" id="sn-user" placeholder="Username"></div>
        <div class="form-row"><input type="password" id="sn-pass" placeholder="Password"></div>
        <div class="form-row"><input type="text" id="sn-table" placeholder="Table (e.g. incident)"></div>
        <div class="form-row"><button class="btn btn-success" onclick="configureServiceNow()">Configure</button></div>
        <div id="sn-status" class="empty">Not configured</div>
      </div>
    </div>
  </div>
</div>
<script>
const API = '/api/v1';
let teamId = '';
function flash(msg, type='success'){const f=document.getElementById('flash');f.textContent=msg;f.className='flash '+type;setTimeout(()=>f.style.display='none',4000)}
document.querySelectorAll('.tabs button').forEach(btn=>btn.addEventListener('click',()=>{document.querySelectorAll('.tabs button').forEach(b=>b.classList.remove('active'));btn.classList.add('active');document.querySelectorAll('.tab-content').forEach(t=>t.classList.remove('active'));document.getElementById('tab-'+btn.dataset.tab).classList.add('active')}));
async function api(path, opts){try{const r=await fetch(API+path,{headers:{'Content-Type':'application/json','Authorization':'Bearer '+localStorage.getItem('token')},...opts});return await r.json()}catch(e){flash(e.message,'error');return null}}

// Members
async function loadMembers(){const d=await api('/users');if(!d)return;const t=document.getElementById('members-table');if(Array.isArray(d)){t.innerHTML=d.map(u=>'<tr><td><strong>'+u.Username+'</strong><br><span style="color:#4a6a8a;font-size:11px">'+u.Email+'</span></td><td><span class="badge '+(u.Role||'viewer')+'">'+(u.Role||'viewer')+'</span></td></tr>').join('')}else{t.innerHTML='<tr><td class="empty">No members found</td></tr>'}}
async function inviteMember(){const email=document.getElementById('invite-email').value;const role=document.getElementById('invite-role').value;if(!email)return flash('Enter an email','error');const d=await api('/users',{method:'POST',body:JSON.stringify({email,password:'changeme',role,team_id:teamId})});if(d)flash('Invited '+email);loadMembers()}

// Projects
async function loadProjects(){const d=await api('/projects');if(!d)return;const t=document.getElementById('projects-table');if(Array.isArray(d)&&d.length){t.innerHTML=d.map(p=>'<tr><td><strong>'+p.Name+'</strong><br><span style="color:#4a6a8a;font-size:11px">'+p.Target+'</span></td><td>'+(p.Tags||[]).map(t=>'<span class="badge viewer">'+t+'</span>').join(' ')+'</td><td>Scans: '+(p.Scan_count||0)+'</td></tr>').join('')}else{t.innerHTML='<tr><td class="empty">No projects yet</td></tr>'}}
async function createProject(){const name=document.getElementById('project-name').value;const target=document.getElementById('project-target').value;const tags=document.getElementById('project-tags').value.split(',').map(t=>t.trim()).filter(Boolean);if(!name||!target)return flash('Name and target required','error');const d=await api('/projects',{method:'POST',body:JSON.stringify({name,target,tags})});if(d)flash('Project created');loadProjects()}

// Schedules
async function loadSchedules(){const d=await api('/schedules');if(!d)return;const t=document.getElementById('schedules-table');if(Array.isArray(d)&&d.length){t.innerHTML=d.map(s=>'<tr><td><strong>'+s.Interval+'</strong><br><span style="color:#4a6a8a;font-size:11px">'+s.Scan_type+'</span></td><td>'+s.Target+'</td><td><span class="badge '+(s.Enabled?'on':'off')+'">'+(s.Enabled?'Active':'Paused')+'</span></td><td><button class="btn btn-sm '+(s.Enabled?'btn-danger':'btn-success')+'" onclick="toggleSchedule(\''+s.ID+'\')">'+(s.Enabled?'Pause':'Resume')+'</button></td></tr>').join('')}else{t.innerHTML='<tr><td class="empty">No schedules yet</td></tr>'}}
async function createSchedule(){const pid=document.getElementById('sched-project').value;const interval=document.getElementById('sched-interval').value;const type=document.getElementById('sched-type').value;const target=document.getElementById('sched-target').value;if(!target)return flash('Target required','error');const d=await api('/schedules',{method:'POST',body:JSON.stringify({project_id:pid,interval,scan_type:type,target})});if(d)flash('Schedule created');loadSchedules()}
async function toggleSchedule(id){const d=await api('/schedules/'+id+'/toggle',{method:'POST'});if(d)flash('Toggled');loadSchedules()}

// Webhooks
async function loadWebhooks(){const d=await api('/webhooks');if(!d)return;const t=document.getElementById('webhooks-table');if(Array.isArray(d)&&d.length){t.innerHTML=d.map(w=>'<tr><td><strong>'+w.Name+'</strong><br><span style="color:#4a6a8a;font-size:11px">'+(w.Events||[]).join(', ')+'</span></td><td style="font-size:12px;color:#4a6a8a">'+w.URL+'</td><td><span class="badge '+(w.Enabled?'on':'off')+'">'+(w.Enabled?'Active':'Off')+'</span></td></tr>').join('')}else{t.innerHTML='<tr><td class="empty">No webhooks yet</td></tr>'}}
async function createWebhook(){const name=document.getElementById('wh-name').value;const url=document.getElementById('wh-url').value;const secret=document.getElementById('wh-secret').value;const events=document.getElementById('wh-events').value.split(',').map(e=>e.trim()).filter(Boolean);if(!name||!url)return flash('Name and URL required','error');const d=await api('/webhooks',{method:'POST',body:JSON.stringify({name,url,secret,events})});if(d)flash('Webhook created');loadWebhooks()}

// Integrations
async function loadIntegrationStatus(){const j=await api('/integrations/jira');if(j&&j.configured)document.getElementById('jira-status').innerHTML='<span class="badge on">Configured</span>';const s=await api('/integrations/servicenow');if(s&&s.configured)document.getElementById('sn-status').innerHTML='<span class="badge on">Configured</span>'}
async function configureJira(){const url=document.getElementById('jira-url').value;const user=document.getElementById('jira-user').value;const token=document.getElementById('jira-token').value;const project=document.getElementById('jira-project').value;if(!url||!user||!token||!project)return flash('All fields required','error');const d=await api('/integrations/jira',{method:'POST',body:JSON.stringify({url,username:user,api_token:token,project,issue_type:'Bug'})});if(d)flash('Jira configured');loadIntegrationStatus()}
async function configureServiceNow(){const url=document.getElementById('sn-url').value;const user=document.getElementById('sn-user').value;const pass=document.getElementById('sn-pass').value;const table=document.getElementById('sn-table').value||'incident';if(!url||!user||!pass)return flash('All fields required','error');const d=await api('/integrations/servicenow',{method:'POST',body:JSON.stringify({url,username:user,password:pass,table})});if(d)flash('ServiceNow configured');loadIntegrationStatus()}

// Load
loadMembers();loadProjects();loadSchedules();loadWebhooks();loadIntegrationStatus();
</script>
</body>
</html>`
