const admin = require("firebase-admin");
function init(){
 if(admin.apps.length)return;
 const raw=process.env.FIREBASE_SERVICE_ACCOUNT;
 if(!raw)throw Error("Thiếu FIREBASE_SERVICE_ACCOUNT");
 const credentials=JSON.parse(raw);
 admin.initializeApp({credential:admin.credential.cert(credentials),databaseURL:"https://kingkongmart-55cc6-default-rtdb.asia-southeast1.firebasedatabase.app"});
}
module.exports=async(req,res)=>{
 if(req.method!=="POST")return res.status(405).json({error:"Method not allowed"});
 try{
  init();
  const token=(req.headers.authorization||"").match(/^Bearer (.+)$/);
  if(!token)return res.status(401).json({error:"Thiếu đăng nhập"});
  const caller=await admin.auth().verifyIdToken(token[1]);
  const db=admin.database();
  const role=(await db.ref("receiving_v1/users/"+caller.uid+"/role").once("value")).val();
  if(role!=="admin")return res.status(403).json({error:"Chỉ quản trị viên"});
  const {email,password}=req.body||{};
  if(typeof email!=="string"||email.length>254||typeof password!=="string"||password.length<6||password.length>128)return res.status(400).json({error:"Email hoặc mật khẩu không hợp lệ"});
  const staff=await admin.auth().createUser({email,password});
  try{await db.ref("receiving_v1/users/"+staff.uid).set({role:"staff",name:email,email,createdAt:admin.database.ServerValue.TIMESTAMP,createdBy:caller.uid});}
  catch(e){await admin.auth().deleteUser(staff.uid).catch(()=>{});throw e;}
  return res.status(200).json({ok:true,uid:staff.uid});
 }catch(e){return res.status(400).json({error:e.code==="auth/email-already-exists"?"Email đã tồn tại":e.message});}
};
