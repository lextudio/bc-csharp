// The names that the C# library gives to its settings, for the code that asks for those of Java
namespace Org.BouncyCastle.Utilities {
	public partial class Properties {
		static readonly System.Collections.Generic.Dictionary<string, string> published = Names();
		static System.Collections.Generic.Dictionary<string, string> Names() {
			var all = new System.Collections.Generic.Dictionary<string, string>();
			foreach (string name in new[] {
				"Org.BouncyCastle.Argon2.AllowLegacyMemory",
				"Org.BouncyCastle.Argon2.MaxMemoryExp",
				"Org.BouncyCastle.Argon2.MaxPasses",
				"Org.BouncyCastle.Argon2.MaxParallelism",
				"Org.BouncyCastle.Asn1.AllowUnsafeInteger",
				"Org.BouncyCastle.Asn1.MaxDepth",
				"Org.BouncyCastle.Asn1.MaxLimit",
				"Org.BouncyCastle.Cms.AllowLegacyKeyAgreeKdf",
				"Org.BouncyCastle.Cms.AllowLenientRsaPkcs1",
				"Org.BouncyCastle.DH.AllowShortPrivateValue",
				"Org.BouncyCastle.DH.MaxSize",
				"Org.BouncyCastle.Dsa.MaxSize",
				"Org.BouncyCastle.EC.F2m_MaxSize",
				"Org.BouncyCastle.EC.Fp_MaxSize",
				"Org.BouncyCastle.EC.Fp_Certainty",
				"Org.BouncyCastle.Fpe.Disable",
				"Org.BouncyCastle.Fpe.Disable_Ff1",
				"Org.BouncyCastle.Gost.AllowLenientKeyParameters",
				"Org.BouncyCastle.Lms.MaxSeedLength",
				"Org.BouncyCastle.Ocsp.MaxResponseSize",
				"Org.BouncyCastle.OpenPgp.StrictPartialBodyLength",
				"Org.BouncyCastle.Pbe.MaxIterationCount",
				"Org.BouncyCastle.Pbe.MaxScryptMemory",
				"Org.BouncyCastle.Pbe.MinKeyLength",
				"Org.BouncyCastle.Pkcs12.IgnoreUselessPassword",
				"Org.BouncyCastle.Pkcs12.MaxIterationCount",
				"Org.BouncyCastle.Pkcs12.StoreIterationCount",
				"Org.BouncyCastle.Pkcs1.NotStrict",
				"Org.BouncyCastle.PKMac.MaxIterationCount",
				"Org.BouncyCastle.Rsa.AllowUnsafeModulus",
				"Org.BouncyCastle.Rsa.MaxMRTests",
				"Org.BouncyCastle.Rsa.MaxSize",
				"Org.BouncyCastle.Tsp.AllowInconsistentSigningTime",
				"Org.BouncyCastle.Tsp.AllowedImprintAlgorithms",
				"Org.BouncyCastle.X509.Allow_Non-DER_TBSCert",
				"Org.BouncyCastle.X509.MaxCertPathBuildNodes",
				"Org.BouncyCastle.X509.MaxPolicyNodes",
				"Org.BouncyCastle.X509.Sgp22NameConstraints",
				"Org.BouncyCastle.X509.AllowLenientRfc822Name",
				"Org.BouncyCastle.X509.AllowEmptyIssuerCert",
				"Org.BouncyCastle.X509.AllowLenientIPAddressMask",
			}) all[Flat(name)] = name;
			all[Flat("org.bouncycastle.asn1.max_cons_depth")] = "Org.BouncyCastle.Asn1.MaxDepth";
			all[Flat("org.bouncycastle.ec.max_f2m_field_size")] = "Org.BouncyCastle.EC.F2m_MaxSize";
			all[Flat("org.bouncycastle.pkcs12.ignore_useless_passwd")] = "Org.BouncyCastle.Pkcs12.IgnoreUselessPassword";
			all[Flat("org.bouncycastle.pkcs12.max_it_count")] = "Org.BouncyCastle.Pkcs12.MaxIterationCount";
			all[Flat("org.bouncycastle.pkcs12.store_it_count")] = "Org.BouncyCastle.Pkcs12.StoreIterationCount";
			all[Flat("org.bouncycastle.rsa.allow_unsafe_mod")] = "Org.BouncyCastle.Rsa.AllowUnsafeModulus";
			return all;
		}
		static string Flat(string name) => name.Replace("_", "").Replace("-", "").ToLowerInvariant();
		static partial void Own(string propertyName, ref string value) => value = GetProperty(Published(propertyName));
		internal static string Published(string name) => published.TryGetValue(Flat(name), out string known) ? known : name;
	}
}
