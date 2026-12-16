const $ = (id) => document.getElementById(id);
let token = localStorage.getItem("rihla_token");
let isRegister = false;

function showAuth(register = false) {
  isRegister = register;
  $("welcome").classList.add("hidden");
  $("features").classList.add("hidden");
  $("authSection").classList.remove("hidden");
  $("dashboard").classList.add("hidden");
  $("authTitle").textContent = register ? "ابدأ رحلتك" : "أهلاً بعودتك";
  $("authSubtitle").textContent = register ? "أنشئ حسابك وابدأ أول خطوة." : "سجّل دخولك وكمّل رحلتك.";
  $("authSubmit").textContent = register ? "إنشاء الحساب" : "تسجيل الدخول";
  $("nameLabel").classList.toggle("hidden", !register);
  $("switchAuth").innerHTML = register
    ? 'لديك حساب بالفعل؟ <button id="switchBtn">سجّل الدخول</button>'
    : 'ليس لديك حساب؟ <button id="switchBtn">أنشئ حسابًا</button>';
  $("switchBtn").onclick = () => showAuth(!isRegister);
  $("authMessage").textContent = "";
  window.scrollTo({top:0,behavior:"smooth"});
}
function showHome() {
  $("welcome").classList.remove("hidden");
  $("features").classList.remove("hidden");
  $("authSection").classList.add("hidden");
  $("dashboard").classList.add("hidden");
}
["loginTop","loginHero"].forEach(id => $(id).onclick = () => showAuth(false));
["registerTop","startBtn"].forEach(id => $(id).onclick = () => showAuth(true));
$("backHome").onclick = showHome;

async function api(url, options = {}) {
  const headers = { "Content-Type":"application/json", ...(options.headers || {}) };
  if (token) headers.Authorization = `Bearer ${token}`;
  const response = await fetch(url, {...options, headers});
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "حدث خطأ غير متوقع.");
  return data;
}
$("authForm").onsubmit = async (e) => {
  e.preventDefault();
  $("authMessage").textContent = "جارٍ تنفيذ الطلب...";
  try {
    const body = { email:$("email").value, password:$("password").value };
    if (isRegister) body.name = $("name").value;
    const data = await api(isRegister ? "/api/auth/register" : "/api/auth/login", {
      method:"POST", body:JSON.stringify(body)
    });
    token = data.token;
    localStorage.setItem("rihla_token", token);
    await loadDashboard(data.user);
  } catch (err) { $("authMessage").textContent = err.message; }
};

async function loadDashboard(userFromLogin) {
  try {
    const data = userFromLogin ? {user:userFromLogin} : await api("/api/me");
    const user = data.user;
    $("welcome").classList.add("hidden"); $("features").classList.add("hidden");
    $("authSection").classList.add("hidden"); $("dashboard").classList.remove("hidden");
    $("welcomeName").textContent = `أهلاً، ${user.name}`;
    $("roleText").textContent = `حسابك: ${roleName(user.role)} — رحلة موفقة!`;
    $("ownerPanel").classList.toggle("hidden", user.role !== "owner");
    $("studentPanel").classList.toggle("hidden", user.role !== "student");
    $("staffPanel").classList.toggle("hidden", !["moderator","admin","teacher"].includes(user.role));
    if (user.role === "owner") await loadOwner();
    if (user.role === "student") await loadSubjects();
    if (["moderator","admin","teacher"].includes(user.role)) {
      const names = {manage_students:"إدارة الطلاب",manage_content:"إدارة المحتوى",manage_exams:"إدارة الاختبارات",view_results:"مشاهدة النتائج",send_notifications:"إرسال الإشعارات"};
      $("staffPermissions").innerHTML = Object.entries(user.permissions || {}).filter(([,v])=>v).map(([k])=>`<span>${names[k] || k}</span>`).join("") || "<span>لم تُحدد صلاحيات إضافية بعد</span>";
    }
  } catch (err) {
    localStorage.removeItem("rihla_token"); token = null; showAuth(false);
  }
}
function roleName(role) { return ({owner:"مالك المنصة",admin:"مدير",moderator:"مشرف",teacher:"مدرس",student:"طالب"})[role] || role; }

async function loadOwner() {
  const [stats, users, audit] = await Promise.all([
    api("/api/owner/stats"), api("/api/owner/users"), api("/api/audit")
  ]);
  const total = stats.users.reduce((sum,u)=>sum+u.count,0);
  $("statsGrid").innerHTML = [
    ["إجمالي الحسابات",total],["المواد الدراسية",stats.subjects],
    ["المحاضرات",stats.lessons],["الاختبارات",stats.exams]
  ].map(([label,value])=>`<div class="stat"><small>${label}</small><b>${value}</b></div>`).join("");
  $("usersTable").innerHTML = users.users.map(u=>`<tr>
    <td>${escapeHtml(u.name)}</td><td>${escapeHtml(u.email)}</td><td>${roleName(u.role)}</td>
    <td>${u.active?"نشط":"موقوف"}</td><td>${u.role==="owner"?"—":`<button class="small-action" onclick="toggleUser(${u.id},${!u.active})">${u.active?"إيقاف":"تفعيل"}</button>`}</td>
  </tr>`).join("") || '<tr><td colspan="5">لا توجد حسابات.</td></tr>';
  $("auditList").innerHTML = audit.logs.map(a=>`<div class="audit-item">${escapeHtml(a.actor_name || "النظام")} — ${escapeHtml(a.action)} — ${new Date(a.created_at).toLocaleString("ar-EG")}</div>`).join("") || "لا توجد عمليات مسجلة بعد.";
}
function escapeHtml(s="") { return String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
window.toggleUser = async (id, active) => {
  if (!confirm(active ? "تفعيل هذا الحساب؟" : "إيقاف هذا الحساب؟")) return;
  try { await api(`/api/owner/users/${id}/status`,{method:"PATCH",body:JSON.stringify({active})}); await loadOwner(); }
  catch(e){ alert(e.message); }
};
$("moderatorForm").onsubmit = async e => {
  e.preventDefault(); $("modMessage").textContent = "جارٍ إنشاء المشرف...";
  const permissions = {};
  document.querySelectorAll(".permissions input").forEach(input=>permissions[input.value]=input.checked);
  try {
    await api("/api/owner/moderators",{method:"POST",body:JSON.stringify({
      name:$("modName").value,email:$("modEmail").value,password:$("modPassword").value,permissions
    })});
    $("moderatorForm").reset(); $("modMessage").textContent = "تم إنشاء حساب المشرف بنجاح.";
    await loadOwner();
  } catch(err){ $("modMessage").textContent = err.message; }
};
$("subjectForm").onsubmit = async e => {
  e.preventDefault(); $("subjectMessage").textContent = "جارٍ الإضافة...";
  try {
    await api("/api/subjects",{method:"POST",body:JSON.stringify({title:$("subjectTitle").value,description:$("subjectDescription").value})});
    $("subjectForm").reset(); $("subjectMessage").textContent = "تمت إضافة المادة.";
  } catch(err){ $("subjectMessage").textContent = err.message; }
};
async function loadSubjects() {
  const data = await api("/api/subjects");
  $("subjectList").innerHTML = data.subjects.map(s=>`<div class="subject-item">${escapeHtml(s.title)}</div>`).join("") || "لم تتم إضافة مواد بعد.";
}
$("logoutBtn").onclick = () => { localStorage.removeItem("rihla_token"); token=null; showHome(); };
if (token) loadDashboard(); else showHome();
