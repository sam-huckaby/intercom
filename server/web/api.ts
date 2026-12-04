export async function api<T>(path:string,method = "GET",body?:unknown):Promise<T> {
  const response = await fetch(`/api${path}`,{
    method,credentials:"same-origin",
    headers:method === "GET" ? {} : { "Content-Type":"application/json","X-Intercom-Request":"1" },
    body:method === "GET" ? undefined : JSON.stringify(body ?? {}),
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error ?? "Request failed");
  return data;
}
