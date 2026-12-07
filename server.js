require("dotenv").config();

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const crypto = require("crypto");
// Firebase Phone OTP is handled by the separate login backend.


const {
  createClient
} = require("@supabase/supabase-js");

// ENVIRONMENT VARIABLES
const required = [
  "SUPABASE_URL",
  "SUPABASE_SERVICE_ROLE_KEY"
];

for (const name of required) {
  if (!process.env[name]) {
    throw new Error(`Missing environment variable: ${name}`);
  }
}

// SUPABASE
const supabase = createClient(
  process.env.SUPABASE_URL.trim().replace(/\/+$/, ""),
  process.env.SUPABASE_SERVICE_ROLE_KEY.trim(),
  {
    auth: {
      persistSession: false,
      autoRefreshToken: false
    }
  }
);

// EXPRESS
const app = express();

const PORT = process.env.PORT || 3000;

const TABLE = "resturnatappplication";
const BUCKET = "restaurant-applications";
const DOCUMENT_BUCKET = "restaurant-certificates";

app.disable("x-powered-by");

app.use(helmet());

app.use(cors());

app.use(express.json({
  limit: "100kb"
}));

app.use("/api", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 60,
  standardHeaders: "draft-7",
  legacyHeaders: false
}));

// HELPERS
function cleanText(value, max = 300) {
  if (typeof value !== "string") return null;

  return value.trim().slice(0, max);
}

function cleanObject(value) {
  if (
    value &&
    typeof value === "object" &&
    !Array.isArray(value)
  ) {
    return value;
  }

  return {};
}

function validId(id) {
  return /^[1-9]\d*$/.test(String(id));
}

function serverError(res, error, message) {
  console.error(message, error);

  return res.status(500).json({
    success: false,
    message
  });
}

// SUPABASE AUTH ADMIN CHECK
async function adminOnly(req, res, next) {
  try {
    const authorization =
      req.headers.authorization || "";

    const token = authorization.replace(
      /^Bearer\s+/i,
      ""
    );

    if (!token) {
      return res.status(401).json({
        success: false,
        message: "Login required"
      });
    }

    const { data, error } =
      await supabase.auth.getUser(token);

    if (error || !data?.user) {
      return res.status(401).json({
        success: false,
        message: "Invalid login session"
      });
    }

    const user = data.user;

    if (user.app_metadata?.role !== "admin") {
      return res.status(403).json({
        success: false,
        message: "Admin access required"
      });
    }

    req.adminUser = user;
    req.adminSupabase = createClient(process.env.SUPABASE_URL.trim().replace(/\/+$/, ""), process.env.SUPABASE_SERVICE_ROLE_KEY.trim(), {global:{headers:{Authorization:`Bearer ${token}`}},auth:{persistSession:false,autoRefreshToken:false}});

    next();

  } catch (error) {
    console.error(error);

    return res.status(500).json({
      success: false,
      message: "Authentication failed"
    });
  }
}

// Partner applications and uploads do not require a second OTP token check.

// Public Firebase web configuration (optional; OTP backend is separate).
app.get("/firebase-config", (req,res) => {
  if (!process.env.FIREBASE_WEB_CONFIG_JSON) return res.status(503).json({success:false,message:"Firebase web config not configured"});
  try {
    const c = JSON.parse(process.env.FIREBASE_WEB_CONFIG_JSON);
    const {apiKey,authDomain,projectId,appId,messagingSenderId,storageBucket} = c;
    if (!apiKey || !authDomain || !projectId || !appId) throw new Error("Missing Firebase web config fields");
    res.json({apiKey,authDomain,projectId,appId,messagingSenderId,storageBucket});
  } catch(e) { res.status(500).json({success:false,message:"Invalid Firebase web configuration"}); }
});

// HOME / HEALTH CHECK
app.get("/", (req, res) => {
  res.json({
    success: true,
    app: "Foodnati Restaurant API",
    status: "running",
    database: "Supabase"
  });
});

// Convert an uploaded image path into its public Supabase Storage URL.
// Only URLs for this project's restaurant-applications bucket are accepted.
const publicImagePrefix = `${process.env.SUPABASE_URL.replace(/\/$/, "")}/storage/v1/object/public/${BUCKET}/`;
function imagePublicUrl(value) {
  if (typeof value !== "string") return null;
  const path = value.startsWith(publicImagePrefix) ? value.slice(publicImagePrefix.length) : value;
  if (!/^uploads\/[a-f0-9-]+\.(jpg|png|webp)$/.test(path)) return null;
  return publicImagePrefix + path;
}

// Read only the verified phone owner's latest application status.
app.get("/api/restaurant/my-status", async (req,res)=>{
 res.set("Cache-Control","no-store");
 try {
  const token=(req.headers.authorization||"").match(/^Bearer (\S+)$/i)?.[1];
  if(!token)return res.status(401).json({success:false,message:"Login required"});
  const configResponse=await fetch("https://cezooooo-backend.onrender.com/firebase-config",{signal:AbortSignal.timeout(15000)});
  if(!configResponse.ok)throw new Error("OTP configuration unavailable");
  const cfg=await configResponse.json();
  if(!cfg.apiKey||!cfg.projectId)throw new Error("Invalid OTP configuration");
  const lookup=await fetch("https://identitytoolkit.googleapis.com/v1/accounts:lookup?key="+encodeURIComponent(cfg.apiKey),{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({idToken:token}),signal:AbortSignal.timeout(15000)});
  if(!lookup.ok)return res.status(401).json({success:false,message:"Invalid login session"});
  const account=(await lookup.json()).users?.[0];
  const phone=account?.phoneNumber||"";
  if(account?.disabled||!/^\+91[6-9]\d{9}$/.test(phone))return res.status(403).json({success:false,message:"Verified phone required"});
  const {data,error}=await supabase.from(TABLE).select("id,restaurant_name,application_status").eq("mobile_number",phone.slice(3)).order("created_at",{ascending:false}).order("id",{ascending:false}).limit(1).maybeSingle();
  if(error)throw error;
  return res.json({success:true,application:data||null});
 }catch(error){return serverError(res,error,"Application status check failed");}
});

// CREATE RESTAURANT APPLICATION
app.post("/api/restaurant/apply", async (req, res) => {
  try {
    const b = req.body || {};

    const restaurant_name = cleanText(
      b.restaurant_name,
      200
    );

    const mobile_number = cleanText(
      b.mobile_number,
      20
    );

    if (!restaurant_name || !mobile_number) {
      return res.status(400).json({
        success: false,
        message: "Restaurant name and mobile required"
      });
    }

    if (!/^[+]?[0-9 -]{10,20}$/.test(mobile_number)) {
      return res.status(400).json({
        success: false,
        message: "Invalid mobile number"
      });
    }

    if (!Array.isArray(b.food_menu_images) || b.food_menu_images.length > 5 ||
        b.food_menu_images.some(p => !imagePublicUrl(p))) {
      return res.status(400).json({ success: false, message: "Maximum five valid uploaded menu images allowed" });
    }
    const restaurantImageInput = b.restaurant_image_url || cleanObject(b.restaurant_details).restaurant_image_url;
    if (restaurantImageInput && !imagePublicUrl(restaurantImageInput)) {
      return res.status(400).json({ success: false, message: "Invalid restaurant image URL" });
    }

    const certificatePath = b.fssai_certificate_path || null;
    const fssaiNumber = cleanText(b.fssai_number, 30);
    if (certificatePath && !fssaiNumber) return res.status(400).json({success:false,message:"Enter FSSAI number."});
    if (fssaiNumber && !certificatePath) return res.status(400).json({success:false,message:"Upload FSSAI certificate."});
    if (certificatePath && (typeof certificatePath !== "string" || !/^certificates\/[a-f0-9-]+\.(jpg|png|webp|pdf)$/.test(certificatePath))) return res.status(400).json({success:false,message:"Invalid certificate path"});
    const payload = {
      fssai_certificate_path: certificatePath,
      restaurant_name,

      owner_name: cleanText(
        b.owner_name,
        200
      ),

      mobile_number,

      food_menu_images:
        Array.isArray(b.food_menu_images)
          ? b.food_menu_images
              .map(imagePublicUrl)
              .slice(0, 5)
          : [],

      // Store the single restaurant photo in the same application row.
      // Accept either the new top-level field or the older nested field.
      restaurant_image_url: imagePublicUrl(
        b.restaurant_image_url || cleanObject(b.restaurant_details).restaurant_image_url
      ),

      fssai_number: cleanText(
        b.fssai_number,
        30
      ),

      location: cleanObject(b.location),

      bank_account: cleanObject(
        b.bank_account
      ),

      pan_card: cleanObject(
        b.pan_card
      ),

      gst_number: cleanText(
        b.gst_number,
        30
      ),

      gst_certificate_url: cleanText(
        b.gst_certificate_url,
        1000
      ),

      restaurant_details: cleanObject(
        b.restaurant_details
      ),

      application_status: "pending"
    };

    const { data, error } = await supabase
      .from(TABLE)
      .insert(payload)
      .select(
        "id,restaurant_name,application_status,created_at"
      )
      .single();
if (error) {
      return serverError(res, error, "Application submission failed");
    }

    return res.status(201).json({
      success: true,
      message: "Application submitted successfully",
      application: data
    });

  } catch (error) {
    return serverError(
      res,
      error,
      "Application submission failed"
    );
  }
});

// GET ALL RESTAURANT APPLICATIONS
app.get(
  "/api/restaurant/applications",
  adminOnly,
  async (req, res) => {
    try {
      const page = Math.max(
        1,
        parseInt(req.query.page, 10) || 1
      );

      const limit = Math.min(
        50,
        Math.max(
          1,
          parseInt(req.query.limit, 10) || 20
        )
      );

      const start = (page - 1) * limit;

      const { data, error, count } =
        await req.adminSupabase
          .from(TABLE)
          .select("*", {
            count: "exact"
          })
          .order("created_at", {
            ascending: false
          })
          .range(
            start,
            start + limit - 1
          );

      if (error) {
        return serverError(
          res,
          error,
          "Failed to load applications"
        );
      }

      return res.json({
        success: true,
        total: count,
        page,
        applications: data
      });

    } catch (error) {
      return serverError(
        res,
        error,
        "Failed to load applications"
      );
    }
  }
);

// GET SINGLE APPLICATION
app.get(
  "/api/restaurant/application/:id",
  adminOnly,
  async (req, res) => {
    try {
      const id = req.params.id;

      if (!validId(id)) {
        return res.status(400).json({
          success: false,
          message: "Invalid application ID"
        });
      }

      const { data, error } = await req.adminSupabase
        .from(TABLE)
        .select("*")
        .eq("id", id)
        .maybeSingle();

      if (error) {
        return serverError(
          res,
          error,
          "Failed to load application"
        );
      }

      if (!data) {
        return res.status(404).json({
          success: false,
          message: "Application not found"
        });
      }

      return res.json({
        success: true,
        application: data
      });

    } catch (error) {
      return serverError(
        res,
        error,
        "Failed to load application"
      );
    }
  }
);

// UPDATE APPLICATION STATUS
app.patch(
  "/api/restaurant/application/:id/status",
  adminOnly,
  async (req, res) => {
    try {
      const id = req.params.id;

      if (!validId(id)) {
        return res.status(400).json({
          success: false,
          message: "Invalid application ID"
        });
      }

      const status =
        req.body?.application_status;

      const allowed = [
        "pending",
        "approved",
        "rejected"
      ];

      if (!allowed.includes(status)) {
        return res.status(400).json({
          success: false,
          message: "Invalid application status"
        });
      }

      const updates = {
        application_status: status,

        rejection_reason:
          status === "rejected"
            ? cleanText(
                req.body.rejection_reason,
                500
              )
            : null,

        updated_at:
          new Date().toISOString()
      };

      const { data, error } = await req.adminSupabase
        .from(TABLE)
        .update(updates)
        .eq("id", id)
        .select(
          "id,application_status,updated_at"
        )
        .maybeSingle();

      if (error) {
        return serverError(
          res,
          error,
          "Failed to update status"
        );
      }

      if (!data) {
        return res.status(404).json({
          success: false,
          message: "Application not found"
        });
      }

      return res.json({
        success: true,
        message: "Status updated successfully",
        application: data
      });

    } catch (error) {
      return serverError(
        res,
        error,
        "Failed to update status"
      );
    }
  }
);

// FILE UPLOAD SETTINGS
const mimeToExt = {
  "image/jpeg": "jpg",
  "image/png": "png",
  "image/webp": "webp",
  "application/pdf": "pdf"
};

const upload = multer({
  storage: multer.memoryStorage(),

  limits: {
    fileSize: 10 * 1024 * 1024
  },

  fileFilter(req, file, cb) {
    cb(
      null,
      Boolean(mimeToExt[file.mimetype])
    );
  }
});

// UPLOAD RESTAURANT DOCUMENT
app.post(
  "/api/restaurant/upload",
  upload.single("file"),
  async (req, res) => {
    try {
      if (!req.file) {
        return res.status(400).json({
          success: false,
          message: "Valid file required"
        });
      }

      const extension =
        mimeToExt[req.file.mimetype];

      // Menu image uploads only; private files are stored by path, not public URL.
      if (!req.file.mimetype.startsWith("image/")) {
        return res.status(400).json({ success: false, message: "Menu images only" });
      }
      const path =
        `uploads/${crypto.randomUUID()}.${extension}`;

      const { error } = await supabase.storage
        .from(BUCKET)
        .upload(
          path,
          req.file.buffer,
          {
            contentType: req.file.mimetype,
            upsert: false
          }
        );

      if (error) {
        console.error("SUPABASE STORAGE ERROR:", error);
        return res.status(500).json({
          success: false,
          message: "File upload failed",
          error: error.message,
          code: error.statusCode || error.code || null
        });
      }

      const { data: publicData } = supabase.storage.from(BUCKET).getPublicUrl(path);
      return res.status(201).json({
        success: true,
        message: "File uploaded successfully",
        bucket: BUCKET,
        path,
        url: publicData.publicUrl
      });

    } catch (error) {
      return serverError(
        res,
        error,
        "File upload failed"
      );
    }
  }
);

// Safe certificate diagnostics: no credentials or document contents in responses.
function certificateError(res, error) {
  const raw = String(error?.message || "");
  const code = String(error?.statusCode || error?.code || "");
  console.error("CERTIFICATE_UPLOAD_ERROR", {code, message: raw});
  let reason = "Storage rejected the upload. Check Render logs for CERTIFICATE_UPLOAD_ERROR.";
  if (/bucket.*not found|bucket.*does not exist/i.test(raw)) reason = "Storage bucket restaurant-certificates not found.";
  else if (/mime|content.type/i.test(raw)) reason = "Certificate file type is not allowed by storage.";
  else if (/size|too large|limit/i.test(raw)) reason = "Certificate exceeds storage file size limit.";
  else if (/permission|policy|unauthorized|forbidden|jwt/i.test(raw) || ["401","403"].includes(code)) reason = "Storage authorization failed. Check Render Supabase credentials and permissions.";
  return res.status(500).json({success:false,message:reason,storage_error:raw.replace(/(?:Bearer\s+)?eyJ[\w.-]+|sb_secret_[\w-]+/gi,"[redacted]").slice(0,500),storage_code:code,project:new URL(process.env.SUPABASE_URL.trim()).hostname,diagnostic_version:"storage-v4"});
}
app.get("/api/restaurant/certificate/status", (req,res)=>{
  return res.json({success:true,bucket:DOCUMENT_BUCKET,certificate_upload:"ready_for_upload_test",verified:false,diagnostic_version:"storage-v4",message:"Bucket metadata check skipped; actual upload requires Storage INSERT permission."});
});

// Upload certificates to a separate private bucket; never return a public URL.
app.post("/api/restaurant/certificate", upload.single("file"), async (req,res)=>{
 try {
  if(!req.file)return res.status(400).json({success:false,message:"Valid certificate required"});
  const path=`certificates/${crypto.randomUUID()}.${mimeToExt[req.file.mimetype]}`;
  const {error}=await supabase.storage.from(DOCUMENT_BUCKET).upload(path,req.file.buffer,{contentType:req.file.mimetype,upsert:false});
  if(error)return certificateError(res,error);
  return res.status(201).json({success:true,path});
 }catch(error){return certificateError(res,error);}
});
// GET PRIVATE DOCUMENT URL
app.get(
  "/api/restaurant/file",
  adminOnly,
  async (req, res) => {
    try {
      const path = req.query.path;

      if (
        typeof path !== "string" ||
        ! /^(uploads|certificates)\/[a-f0-9-]+\.(jpg|png|webp|pdf)$/.test(path)
      ) {
        return res.status(400).json({
          success: false,
          message: "Invalid file path"
        });
      }

      const { data, error } =
        await req.adminSupabase.storage
          .from(path.startsWith("certificates/") ? DOCUMENT_BUCKET : BUCKET)
          .createSignedUrl(path, 300);

      if (error) {
        return serverError(
          res,
          error,
          "Failed to get document"
        );
      }

      return res.json({
        success: true,
        url: data.signedUrl,
        expires_in: 300
      });

    } catch (error) {
      return serverError(
        res,
        error,
        "Failed to get document"
      );
    }
  }
);

// CREATE DELIVERY PARTNER APPLICATION
app.post("/api/delivery/apply", async (req, res) => {
  try {
    const b = req.body || {};
    const mobile_number = typeof b.mobile_number === "string"
      ? b.mobile_number.trim() : "";
    const name = cleanText(b.name, 200);
    const city_name = cleanText(b.city_name, 150);

    if (!/^[6-9][0-9]{9}$/.test(mobile_number)) {
      return res.status(400).json({
        success: false, message: "Enter a valid 10-digit mobile number"
      });
    }
    if (!name || !city_name) {
      return res.status(400).json({
        success: false, message: "Name and city name are required"
      });
    }

    const { error } = await supabase
      .from("delivery_users")
      .insert({ mobile_number, name, city_name });

    if (error) {
      return serverError(res, error, "Delivery application submission failed");
    }
    return res.status(201).json({
      success: true, message: "Application submitted successfully"
    });
  } catch (error) {
    return serverError(res, error, "Delivery application submission failed");
  }
});

// ERROR HANDLER
app.use((err, req, res, next) => {
  console.error(err);

  res.status(400).json({
    success: false,
    message: "Invalid request or upload"
  });
});

// START SERVER
app.listen(PORT, "0.0.0.0", () => {
  console.log(
    `Foodnati Restaurant API running on port ${PORT}`
  );
});
