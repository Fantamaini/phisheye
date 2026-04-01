const adminData = JSON.parse(localStorage.getItem('adminData'));

const items = Array.isArray(adminData)
  ? adminData.map(item => {
      return {
        id: item.id,
        name: item.name,
        email: item.email,
        phone: item.phone,
        address: item.address,
        role: item.role,
        status: item.status,
        createdAt: item.createdAt,
        updatedAt: item.updatedAt
      };
    })
  : [];

console.log(items);

const adminTable = document.getElementById('adminTable');
adminTable.innerHTML = '';

items.forEach(item => {
  const row = adminTable.insertRow();
  row.insertCell().textContent = item.id;
  row.insertCell().textContent = item.name;
  row.insertCell().textContent = item.email;
  row.insertCell().textContent = item.phone;
  row.insertCell().textContent = item.address;
  row.insertCell().textContent = item.role;
  row.insertCell().textContent = item.status;
  row.insertCell().textContent = item.createdAt;
  row.insertCell().textContent = item.updatedAt;
});