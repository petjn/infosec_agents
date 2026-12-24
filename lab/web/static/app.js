const $ = (id) => document.getElementById(id);
const money = (cents) => (cents / 100).toLocaleString("pt-BR", { style: "currency", currency: "BRL" });
let accountId = null;

async function api(path, data) {
  const options = data
    ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data) }
    : {};
  const response = await fetch(path, options);
  const result = await response.json();
  if (!response.ok) throw new Error(result.error);
  return result;
}

async function refresh(query = "") {
  const account = await api(`/api/accounts/${accountId}`);
  $("owner").textContent = account.owner;
  $("balance").textContent = money(account.balance_cents);
  const rows = await api(`/api/transactions?q=${encodeURIComponent(query)}`);
  $("statement").replaceChildren(...rows.map((item) => {
    const row = document.createElement("tr");
    for (const text of [item.description, money(item.amount_cents)]) {
      row.insertCell().textContent = text;
    }
    return row;
  }));
}

function onSubmit(id, action) {
  $(id).addEventListener("submit", async (event) => {
    event.preventDefault();
    $("message").textContent = "";
    try {
      await action(Object.fromEntries(new FormData(event.target)));
    } catch (error) {
      $("message").textContent = error.message;
    }
  });
}

onSubmit("login-form", async (form) => {
  const user = await api("/api/login", form);
  accountId = user.account_id;
  $("login").hidden = true;
  $("logout").hidden = false;
  $(user.role).hidden = false;
  if (user.role === "customer") await refresh();
});

onSubmit("pix-form", async (form) => {
  await api("/api/pix", { amount_cents: Math.round(Number(form.amount) * 100) });
  await refresh();
  $("message").textContent = "Pix enviado.";
});

onSubmit("search-form", (form) => refresh(form.q));

onSubmit("support-form", async (form) => {
  const ticket = encodeURIComponent(form.ticket);
  const customer = await api(`/api/support/customers/${form.account}?ticket=${ticket}`);
  $("support-result").textContent = `${customer.owner} (${customer.username})`;
});

$("logout").addEventListener("click", async () => {
  await api("/api/logout", {});
  location.reload();
});
