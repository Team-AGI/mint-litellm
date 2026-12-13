// 왼쪽 메뉴, 차트, 대화상자와 폼 동작. 외부 자산과 인라인 스크립트는 쓰지 않는다.
var sidebarCompact = window.matchMedia("(max-width: 1100px)");
var sidebarMobile = window.matchMedia("(max-width: 600px)");
var sidebarPreference = false;
try { sidebarPreference = localStorage.getItem("mint.sidebar.collapsed") === "true"; } catch (_) { /* 저장소가 꺼져도 메뉴는 동작한다. */ }
function syncSidebar() {
  document.documentElement.dataset.sidebarCollapsed = String(!sidebarMobile.matches && (sidebarCompact.matches || sidebarPreference));
}
syncSidebar();
function closeSidebar() {
  if (!document.body.classList.contains("shell")) return;
  document.body.classList.remove("menu-visible");
  document.querySelector(".sidebar-backdrop").hidden = true;
  document.querySelector("main").inert = false;
  var sidebar = document.getElementById("sidebar");
  document.querySelector(".topbar").inert = false;
  sidebar.removeAttribute("role");
  sidebar.removeAttribute("aria-modal");
  updateSidebarButtons();
}
function updateSidebarButtons() {
  var expanded = sidebarMobile.matches ? document.body.classList.contains("menu-visible") : document.documentElement.dataset.sidebarCollapsed !== "true";
  document.querySelectorAll("[data-sidebar-toggle]").forEach(function (button) {
    button.setAttribute("aria-expanded", String(expanded));
    button.setAttribute("aria-label", expanded ? (sidebarMobile.matches ? "메뉴 닫기" : "메뉴 접기") : "메뉴 펼치기");
  });
}
function toggleSidebar() {
  if (sidebarMobile.matches) {
    var open = !document.body.classList.contains("menu-visible");
    closeSidebar();
    if (open) {
      document.body.classList.add("menu-visible");
      document.querySelector(".sidebar-backdrop").hidden = false;
      document.querySelector("main").inert = true;
      document.querySelector(".topbar").inert = true;
      var sidebar = document.getElementById("sidebar");
      sidebar.setAttribute("role", "dialog");
      sidebar.setAttribute("aria-modal", "true");
      sidebar.querySelector("button").focus();
    } else { document.querySelector(".menu-open").focus(); }
  } else {
    sidebarPreference = document.documentElement.dataset.sidebarCollapsed !== "true";
    document.documentElement.dataset.sidebarCollapsed = String(sidebarPreference);
    try { localStorage.setItem("mint.sidebar.collapsed", String(sidebarPreference)); } catch (_) { /* 선택은 현재 화면에서 유지된다. */ }
  }
  updateSidebarButtons();
  window.dispatchEvent(new Event("resize"));
}
sidebarCompact.addEventListener("change", function () { syncSidebar(); closeSidebar(); });
sidebarMobile.addEventListener("change", function () { syncSidebar(); closeSidebar(); });
// 차트는 data-chart="{...}" 한 속성으로 그리며 kind 가 stacked · donut · bars 중 하나다.
//   stacked: {kind, labels:[], series:[{name, data:[], decision?}], previous?:[]}
//   donut:   {kind, items:[{name, value, decision?, href?}]}
//   bars:    {kind, labels:[], values:[], horizontal?:bool, links?:[]}
// 결정 값(allow·approve·block·observe)은 결정색 토큰으로, 조각을 누르면 links/href 로 이동한다.
var DECISION_TOKEN = { allow: "--ok", approve: "--wait", block: "--danger", observe: "--off", other: "--chart-4" };
var PALETTE = ["--chart-1", "--chart-2", "--chart-3", "--chart-4", "--chart-5", "--chart-6"];

function token(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}
function colorOf(decision, index) {
  return token(DECISION_TOKEN[decision] || PALETTE[index % PALETTE.length]);
}
function base() {
  return {
    textStyle: { color: token("--muted"), fontFamily: getComputedStyle(document.body).fontFamily },
    backgroundColor: "transparent",
  };
}
function axisStyle() {
  return { axisLine: { lineStyle: { color: token("--border") } }, axisLabel: { color: token("--muted") } };
}

var CHARTS = {
  stacked: function (d) {
    var series = d.series.map(function (s, i) {
      return {
        name: s.name, type: "bar", stack: "n", data: s.data,
        itemStyle: { color: colorOf(s.decision, i) },
      };
    });
    if (d.previous) {
      series.push({
        name: "이전 기간", type: "line", data: d.previous, symbol: "none",
        lineStyle: { type: "dashed", color: token("--off") }, itemStyle: { color: token("--off") },
      });
    }
    return Object.assign(base(), {
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      legend: { top: 0, textStyle: { color: token("--muted") } },
      grid: { left: 40, right: 16, top: 40, bottom: 32 },
      xAxis: Object.assign({ type: "category", data: d.labels }, axisStyle()),
      yAxis: Object.assign({ type: "value", minInterval: 1 }, axisStyle()),
      series: series,
    });
  },
  donut: function (d) {
    return Object.assign(base(), {
      tooltip: { trigger: "item" },
      legend: { orient: "vertical", right: 8, top: "middle", textStyle: { color: token("--muted") } },
      series: [{
        type: "pie", center: ["32%", "50%"], radius: ["42%", "68%"], label: { show: false },
        data: d.items.map(function (it, i) {
          return { name: it.name, value: it.value, href: it.href, itemStyle: { color: colorOf(it.decision, i) } };
        }),
      }],
    });
  },
  lines: function (d) {
    return Object.assign(base(), {
      tooltip: { trigger: "axis", valueFormatter: function (v) { return v == null ? "—" : v + " " + (d.unit || ""); } },
      legend: { top: 0, textStyle: { color: token("--muted") } },
      grid: { left: 48, right: 16, top: 40, bottom: 32 },
      xAxis: Object.assign({ type: "category", data: d.labels }, axisStyle()),
      yAxis: Object.assign({ type: "value", name: d.unit || "" }, axisStyle()),
      series: d.series.map(function (s, i) {
        return {
          name: s.name, type: "line", data: s.data, connectNulls: true, symbol: "circle", symbolSize: 5,
          lineStyle: { color: token(PALETTE[i]) }, itemStyle: { color: token(PALETTE[i]) },
        };
      }),
    });
  },
  bars: function (d) {
    var cat = Object.assign({ type: "category", data: d.labels }, axisStyle());
    var val = Object.assign({ type: "value", minInterval: 1 }, axisStyle());
    return Object.assign(base(), {
      tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
      grid: { left: d.horizontal ? 96 : 40, right: 16, top: 16, bottom: 32 },
      xAxis: d.horizontal ? val : cat,
      yAxis: d.horizontal ? Object.assign(cat, { inverse: true }) : val,
      series: [{
        name: "건수", type: "bar", data: d.values, itemStyle: { color: token("--chart-1") },
      }],
    });
  },
};

document.addEventListener("toggle", function (event) {
  if (event.target.matches("details[open]")) event.target.querySelectorAll("[data-chart],[data-bars]").forEach(drawChart);
}, true);

// 이전 속성 형식 호환: data-chart 에 days/allowed/blocked 만 있으면 허용·차단 누적, data-bars 는 세로 막대.
function normalize(el) {
  var raw = el.hasAttribute("data-bars") ? el.getAttribute("data-bars") : el.getAttribute("data-chart");
  var d = JSON.parse(raw);
  if (el.hasAttribute("data-bars")) return Object.assign({ kind: "bars" }, d);
  if (!d.kind && d.days) {
    return {
      kind: "stacked", labels: d.days,
      series: [
        { name: "허용", data: d.allowed, decision: "allow" },
        { name: "차단", data: d.blocked, decision: "block" },
      ],
    };
  }
  return d;
}

function drawChart(el) {
  if (!window.echarts || !el.clientWidth) return;
  var d = normalize(el);
  var build = CHARTS[d.kind];
  if (!build) return;
  var chart = echarts.getInstanceByDom(el) || echarts.init(el);
  chart.setOption(build(d), true);
  chart.off("click");
  chart.on("click", function (p) {
    var href = (p.data && p.data.href) || (d.links && d.links[p.dataIndex]);
    if (href) window.location.assign(href);
  });
}

// 확인 입력(이름 일치·비어 있지 않음)에 따라 같은 폼의 제출 단추를 켜고 끈다. 이벤트는 문서에서 위임해 받으므로
// htmx 기록 복원·뒤로 가기 복원 뒤에도 다시 붙일 필요가 없고, 복원 직후에는 현재 입력값으로 상태만 맞춘다.
function syncGuard(input) {
  var form = input.form;
  if (!form) return;
  if (input.hasAttribute("data-confirm")) {
    var go = form.querySelector("button[data-needs-confirm]");
    if (go) go.disabled = input.value !== input.getAttribute("data-confirm");
  } else {
    var send = form.querySelector("button[type=submit]");
    if (send) send.disabled = input.value.trim() === "";
  }
}
function syncGuards(root) {
  root.querySelectorAll("input[data-confirm],input[data-needs-text]").forEach(syncGuard);
}
document.addEventListener("input", function (event) {
  if (event.target.matches && event.target.matches("input[data-confirm],input[data-needs-text]")) syncGuard(event.target);
});
document.addEventListener("htmx:historyRestore", function () { syncGuards(document); });
window.addEventListener("pageshow", function () { syncGuards(document); });
function initConsole(root) {
  closeSidebar();
  root.querySelectorAll("[data-chart],[data-bars]").forEach(drawChart);
  syncGuards(root);
  // 시간 범위 칩: 고르면 바로 조회한다(인라인 핸들러 대신).
  root.querySelectorAll("[data-autosubmit]").forEach(function (input) {
    input.addEventListener("change", function () { input.form.requestSubmit(); });
  });
  // 행 전체 클릭: 첫 링크로 이동한다(행 안의 버튼·링크·입력을 누른 경우는 제외).
  root.querySelectorAll("table.clickable tbody tr").forEach(function (row) {
    row.addEventListener("click", function (event) {
      if (event.target.closest("a,button,input,select,textarea,label")) return;
      var link = row.querySelector("a[href]");
      if (link) link.click();
    });
  });
}
// 처리 중 표시: 변경 요청(POST)을 보내면 제출 단추를 잠그고 「처리 중…」을 보인다. 응답이 없거나
// 파일을 내려받는 요청이라 화면이 안 바뀌어도 15초 뒤에 풀린다. 잠그지 않을 폼은 data-no-busy.
var BUSY_TEXT = "처리 중…";
function releaseBusy(button) {
  if (button.getAttribute("aria-busy") !== "true") return;
  button.removeAttribute("aria-busy");
  button.disabled = false;
  button.innerHTML = button.dataset.idleHtml;
}
function lockBusy(form, submitter) {
  var buttons = submitter ? [submitter] : Array.prototype.slice.call(form.querySelectorAll("button[type=submit], button:not([type])"));
  buttons.forEach(function (button) {
    if (button.disabled || button.tagName !== "BUTTON") return;
    button.dataset.idleHtml = button.innerHTML;
    button.setAttribute("aria-busy", "true");
    button.disabled = true;
    button.textContent = BUSY_TEXT;
    setTimeout(function () { releaseBusy(button); }, 15000);
  });
}
document.addEventListener("submit", function (event) {
  var form = event.target;
  if (!form.matches || (form.method || "").toLowerCase() !== "post" || form.hasAttribute("data-no-busy")) return;
  // 단추를 바로 끄면 그 단추의 값이 폼에서 빠지므로, 폼 값이 만들어진 다음에 잠근다.
  setTimeout(function () { lockBusy(form, event.submitter); }, 0);
});
document.addEventListener("htmx:afterRequest", function (event) {
  document.querySelectorAll("button[aria-busy=true]").forEach(releaseBusy);
});
window.addEventListener("pageshow", function (event) {
  if (event.persisted) document.querySelectorAll("button[aria-busy=true]").forEach(releaseBusy);
});
document.addEventListener("DOMContentLoaded", function () { initConsole(document); });
document.addEventListener("htmx:afterSettle", function (event) {
  initConsole(event.target);
  // 최초 신청 POST에서 받은 완성된 양식만 이어서 제출한다. 뒤로 가기나 오류 응답은 제외한다.
  var request = event.detail.requestConfig;
  var resolved = event.target.querySelector(".intake-entry [data-intake-resolved]");
  if (!resolved || !request || request.verb !== "post" || request.parameters.step || event.detail.xhr.status !== 200) return;
  var form = resolved.closest("form");
  if (request.path !== form.getAttribute("action")) return;
  resolved.removeAttribute("data-intake-resolved");
  if (form.checkValidity()) form.requestSubmit(form.querySelector('button.primary[type="submit"]'));
  else form.querySelector("details").open = true;
});
document.addEventListener("click", function (event) {
  if (event.target.closest("[data-sidebar-toggle]")) { toggleSidebar(); return; }
  if (event.target.closest("[data-sidebar-close]")) {
    closeSidebar();
    document.querySelector(".menu-open").focus();
    return;
  }
  if (event.target.closest("[data-history-back]")) { window.history.back(); return; }
  var copy = event.target.closest("[data-copy]");
  if (copy) {
    var text = copy.getAttribute("data-copy");
    var done = function () {
      var label = copy.textContent;
      copy.textContent = "복사됨";
      setTimeout(function () { copy.textContent = label; }, 1500);
    };
    // http 주소(사내망)에서는 navigator.clipboard가 없다: 숨긴 입력칸을 골라 execCommand로 복사한다
    var fallback = function () {
      var area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
      document.body.removeChild(area);
      if (ok) done(); else window.prompt("복사할 내용", text);
    };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done, fallback);
    } else {
      fallback();
    }
    return;
  }
  var open = event.target.closest("[data-dialog-open]");
  if (open) {
    var dialog = document.getElementById(open.getAttribute("data-dialog-open"));
    if (dialog && dialog.showModal) {
      dialog.showModal();
      var field = dialog.querySelector('input:not([type="hidden"]):enabled, textarea:enabled, select:enabled');
      if (field) field.focus();
    }
  } else if (event.target.closest("[data-dialog-close]")) {
    var parent = event.target.closest("dialog");
    if (parent) parent.close();
  }
});
document.addEventListener("keydown", function (event) {
  if (document.body.classList.contains("menu-visible")) {
    if (event.key === "Escape") {
      closeSidebar();
      document.querySelector(".menu-open").focus();
      return;
    }
    if (event.key === "Tab") {
      var items = document.querySelectorAll("#sidebar button, #sidebar a");
      var first = items[0], last = items[items.length - 1];
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    }
  }
  if (!event.isComposing && !event.altKey && !event.ctrlKey && !event.metaKey && ["j","k","J","K"].includes(event.key)) {
    var link = event.target.closest(".intake-queue td:first-child a");
    if (link) {
      event.preventDefault();
      var row = link.closest("tr");
      var next = event.key.toLowerCase() === "j" ? row.nextElementSibling : row.previousElementSibling;
      if (next) next.querySelector("a").focus();
    }
  }
  if (event.key !== "Escape") return;
  var drawer = document.querySelector(".drawer[data-close]");
  if (drawer) window.location.assign(drawer.getAttribute("data-close"));
});
window.addEventListener("resize", function () {
  document.querySelectorAll("[data-chart],[data-bars]").forEach(function (el) {
    var chart = window.echarts && echarts.getInstanceByDom(el);
    if (chart) chart.resize();
  });
});
// 증빙 종류마다 「해당 없음」 허용 여부가 다르다: 고른 종류가 허용할 때만 칸을 보인다
document.addEventListener("change", function (event) {
  var select = event.target.closest("[data-na-toggle]");
  if (!select || !select.form) return;
  var box = select.form.querySelector("[data-na-box]");
  if (!box) return;
  var allowed = select.selectedOptions[0] && select.selectedOptions[0].hasAttribute("data-na");
  box.disabled = !allowed;
  if (!allowed) box.checked = false;
  var row = box.closest("[data-na-row]");
  if (row) row.hidden = !allowed;
});
// 긴 칸: 표 칸·상세 값의 글이 길면 3줄로 접고 눌러서 펼친다(단추·입력·펼침이 든 칸은 그대로 둔다)
var LONG_TEXT = 40;  // 이보다 짧은 글은 재지 않는다
function clampLong(root) {
  // 1단계: 후보 칸을 모두 감싸 접는다(쓰기만). 2단계: 실제로 넘치지 않는 칸은 되돌린다(읽기 묶음).
  var made = [];
  (root || document).querySelectorAll("td:not([data-long-seen]), dl.detail dd:not([data-long-seen]), [data-clamp]:not([data-long-seen])").forEach(function (cell) {
    cell.setAttribute("data-long-seen", "");
    // 단추·펼침이 든 칸은 칸 대신 그 안의 글(data-clamp)만 접는다
    if (!cell.hasAttribute("data-clamp") && cell.querySelector("button, a, input, select, textarea, details, form, pre, table, .badge, [data-clamp]")) return;
    if ((cell.textContent || "").trim().length < LONG_TEXT) return;
    var box = document.createElement("div");
    box.className = "clamp";
    while (cell.firstChild) box.appendChild(cell.firstChild);
    cell.appendChild(box);
    var mark = cell.closest("table.clickable") ? "long-static" : "long";  // 행을 누르면 상세로 간다
    cell.classList.add(mark);
    made.push([cell, box, mark]);
  });
  // 좁은 칸에서는 짧은 글도 여러 줄이 된다: 글자 수가 아니라 실제로 3줄을 넘칠 때만 접어 둔다
  var fits = made.filter(function (m) { return m[1].scrollHeight <= m[1].clientHeight + 2; });
  fits.forEach(function (m) {
    m[0].classList.remove(m[2]);
    while (m[1].firstChild) m[0].insertBefore(m[1].firstChild, m[1]);
    m[1].remove();
  });
  made.forEach(function (m) {
    if (m[2] !== "long" || !m[1].isConnected) return;
    m[0].setAttribute("tabindex", "0");
    m[0].setAttribute("aria-expanded", "false");
    m[0].title = "눌러서 전체 보기";
  });
}
function toggleLong(cell) {
  var open = cell.classList.toggle("open");
  cell.setAttribute("aria-expanded", open ? "true" : "false");
  cell.title = open ? "눌러서 접기" : "눌러서 전체 보기";
}
document.addEventListener("click", function (event) {
  var cell = event.target.closest(".long");
  if (cell && !window.getSelection().toString()) toggleLong(cell);
});
document.addEventListener("keydown", function (event) {
  if ((event.key === "Enter" || event.key === " ") && event.target.classList && event.target.classList.contains("long")) {
    event.preventDefault();
    toggleLong(event.target);
  }
});
document.addEventListener("DOMContentLoaded", function () { clampLong(); });
document.addEventListener("htmx:afterSettle", function (event) { clampLong(event.target); });

// 처리 결과 알림(?ok=)은 한 번만 보인다. 보인 뒤 주소에서 지워 새로고침·같은 화면의 다음 작업에서
// 지난 알림(예: 「계정을 만드는 중입니다」)이 다시 뜨지 않게 한다.
function dropNotice() {
  var url = new URL(window.location.href);
  if (!url.searchParams.has("ok")) return;
  url.searchParams.delete("ok");
  window.history.replaceState(window.history.state, "", url.pathname + url.search + url.hash);
}
document.addEventListener("DOMContentLoaded", dropNotice);
document.addEventListener("htmx:afterSettle", dropNotice);
document.addEventListener("htmx:pushedIntoHistory", dropNotice);
