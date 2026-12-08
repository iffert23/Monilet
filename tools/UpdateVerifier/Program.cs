using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

// Standalone public-distribution verifier. No application source or private key is needed.
try{
 if(args.Length!=3)throw new ArgumentException("Expected manifest, pinned public-key JSON and installer");
 var data=File.ReadAllText(args[0]);if(Encoding.UTF8.GetByteCount(data)>65536)throw new ArgumentException("Oversized manifest");
 using var doc=JsonDocument.Parse(data);var fields=new Dictionary<string,JsonElement>(StringComparer.OrdinalIgnoreCase);
 foreach(var p in doc.RootElement.EnumerateObject())if(!fields.TryAdd(p.Name,p.Value))throw new ArgumentException("Duplicate manifest field");
 string Str(string k)=>fields[k].GetString()??throw new ArgumentException("Null manifest field");
 bool available=fields["available"].GetBoolean();int schema=fields["signatureVersion"].GetInt32();
 string version=Str("version"),url=Str("downloadUrl"),hash=Str("sha256"),notes=Str("notes"),algorithm=Str("signatureAlgorithm"),keyId=Str("keyId"),signature=Str("signature");
 if(schema!=1||algorithm!="ECDSA-P256-SHA256-P1363"||!available||version.Length>40||!Version.TryParse(version,out _)||url.Length>2048||!Uri.TryCreate(url,UriKind.Absolute,out var parsed)||parsed.Scheme!="https"||!parsed.AbsoluteUri.StartsWith("https://github.com/iffert23/Monilet/releases/download/",StringComparison.OrdinalIgnoreCase)||!Regex.IsMatch(hash,"^[a-fA-F0-9]{64}$")||notes.Length>16384||keyId.Length>128||signature.Length>256)throw new ArgumentException("Invalid signed metadata");
 using var keyDoc=JsonDocument.Parse(File.ReadAllText(args[1]));byte[]? publicKey=null;var ids=new HashSet<string>(StringComparer.Ordinal);
 foreach(var entry in keyDoc.RootElement.EnumerateArray()){
  string id=entry.GetProperty("keyId").GetString()!;var der=Convert.FromBase64String(entry.GetProperty("subjectPublicKeyInfo").GetString()!);
  using var candidate=ECDsa.Create();candidate.ImportSubjectPublicKeyInfo(der,out int length);
  if(length!=der.Length||candidate.KeySize!=256||candidate.ExportParameters(false).Curve.Oid.Value!="1.2.840.10045.3.1.7"||id!="win-p256-"+Convert.ToHexString(SHA256.HashData(der)).ToLowerInvariant()||!ids.Add(id))throw new ArgumentException("Invalid pinned key");
  if(id==keyId)publicKey=der;
 }
 if(publicKey is null)throw new ArgumentException("No matching owner public key configured");
 using var bytes=new MemoryStream();using(var json=new Utf8JsonWriter(bytes)){
  json.WriteStartObject();json.WriteString("context","Monilet.Windows.Update.v1");json.WriteNumber("signatureVersion",schema);json.WriteString("signatureAlgorithm",algorithm);json.WriteString("keyId",keyId);json.WriteBoolean("available",available);json.WriteString("version",version);json.WriteString("downloadUrl",url);json.WriteString("sha256",hash);json.WriteString("notes",notes);json.WriteEndObject();
 }
 var sig=Convert.FromBase64String(signature);using var key=ECDsa.Create();key.ImportSubjectPublicKeyInfo(publicKey,out _);
 if(sig.Length!=64||Convert.ToBase64String(sig)!=signature||!key.VerifyData(bytes.ToArray(),sig,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation))throw new ArgumentException("Untrusted update signature");
 using var installer=File.OpenRead(args[2]);
 if(installer.Length>256L*1024*1024||!Convert.ToHexString(SHA256.HashData(installer)).Equals(hash,StringComparison.OrdinalIgnoreCase))throw new ArgumentException("Installer hash does not match signed manifest");
 Console.WriteLine("PASS: independently verified signed manifest and exact installer");return 0;
}catch(Exception error){Console.Error.WriteLine("ERROR: "+error.Message);return 1;}
