import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...corsHeaders, "Content-Type": "application/json" } });

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);

  const url = Deno.env.get("SUPABASE_URL");
  const anon = Deno.env.get("SUPABASE_ANON_KEY");
  const service = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!url || !anon || !service) return json({ error: "إعدادات الخادم غير مكتملة" }, 500);

  const authHeader = req.headers.get("Authorization") || "";
  const userClient = createClient(url, anon, { global: { headers: { Authorization: authHeader } } });
  const { data: authData, error: authError } = await userClient.auth.getUser();
  if (authError || !authData.user) return json({ error: "يجب تسجيل الدخول" }, 401);

  const adminClient = createClient(url, service);
  const { data: actor, error: actorError } = await adminClient
    .from("sf_profiles").select("role").eq("id", authData.user.id).single();
  if (actorError || actor?.role !== "admin") return json({ error: "هذه العملية متاحة للمدير فقط" }, 403);

  let body: any;
  try { body = await req.json(); } catch { return json({ error: "بيانات الطلب غير صحيحة" }, 400); }
  const full_name = String(body.full_name || "").trim();
  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  const role = String(body.role || "cashier");
  if (!full_name || !email || password.length < 8 || !["admin", "cashier", "stock"].includes(role)) {
    return json({ error: "أدخل الاسم والبريد وكلمة مرور 8 أحرف على الأقل وصلاحية صحيحة" }, 400);
  }

  const { data: created, error: createError } = await adminClient.auth.admin.createUser({
    email, password, email_confirm: true, user_metadata: { full_name },
  });
  if (createError || !created.user) return json({ error: createError?.message || "تعذر إنشاء الحساب" }, 400);

  // The database trigger creates a cashier profile; set the requested role server-side.
  const { error: profileError } = await adminClient.from("sf_profiles")
    .upsert({ id: created.user.id, email, full_name, role }, { onConflict: "id" });
  if (profileError) {
    await adminClient.auth.admin.deleteUser(created.user.id);
    return json({ error: "تم التراجع عن إنشاء الحساب بسبب خطأ في ملف الموظف: " + profileError.message }, 500);
  }
  return json({ ok: true, user_id: created.user.id });
});
