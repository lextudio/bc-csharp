namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using CustomNamedCurves = Org.BouncyCastle.Crypto.EC.CustomNamedCurves;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECNamedDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECNamedDomainParameters;
using NistNamedCurves = Org.BouncyCastle.Asn1.Nist.NistNamedCurves;
using ISecObjectIdentifiers = Org.BouncyCastle.Asn1.Sec.ISecObjectIdentifiers;
using Strings = Org.BouncyCastle.Utilities.Strings;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;

public partial class SshNamedCurves {
	private static readonly Map<DerObjectIdentifier, string> oidToName;

	internal sealed class HashMap_1 : HashMap<string, DerObjectIdentifier> {
		internal HashMap_1() {
			Init_();
		}

		private void Init_() {
			{
				Put("nistp256", ISecObjectIdentifiers.SecP256r1);
				Put("nistp384", ISecObjectIdentifiers.SecP384r1);
				Put("nistp521", ISecObjectIdentifiers.SecP521r1);
				Put("nistk163", ISecObjectIdentifiers.SecT163k1);
				Put("nistp192", ISecObjectIdentifiers.SecP192r1);
				Put("nistp224", ISecObjectIdentifiers.SecP224r1);
				Put("nistk233", ISecObjectIdentifiers.SecT233k1);
				Put("nistb233", ISecObjectIdentifiers.SecT233r1);
				Put("nistk283", ISecObjectIdentifiers.SecT283k1);
				Put("nistk409", ISecObjectIdentifiers.SecT409k1);
				Put("nistb409", ISecObjectIdentifiers.SecT409r1);
				Put("nistt571", ISecObjectIdentifiers.SecT571k1);
			}
		}
	}

	private static readonly Map<string, DerObjectIdentifier> oidMap;

	internal sealed class HashMap_2 : HashMap<string, string> {
		internal HashMap_2() {
			Init_();
		}

		private void Init_() {
			{
				string[][] curves = new string[][] { new string[] { "secp256r1", "nistp256" }, new string[] { "secp384r1", "nistp384" }, new string[] { "secp521r1", "nistp521" }, new string[] { "sect163k1", "nistk163" }, new string[] { "secp192r1", "nistp192" }, new string[] { "secp224r1", "nistp224" }, new string[] { "sect233k1", "nistk233" }, new string[] { "sect233r1", "nistb233" }, new string[] { "sect283k1", "nistk283" }, new string[] { "sect409k1", "nistk409" }, new string[] { "sect409r1", "nistb409" }, new string[] { "sect571k1", "nistt571" } };
				for (int i = 0; i != curves.Length; i++) {
					string[] item = curves[i];
					Put(item[0], item[1]);
				}
			}
		}
	}

	private static readonly Map<string, string> curveNameToSSHName;

	internal sealed class HashMap_3 : HashMap<ECCurve, string> {
		internal HashMap_3() {
			Init_();
		}

		private void Init_() {
			{
				Enumeration<object> e = Org.BouncyCastle.Sharpen.NetCollections.From(CustomNamedCurves.Names, (Enumeration<object>)null);
				while (e.HasMoreElements()) {
					string name = (string)e.NextElement();
					ECCurve curve = CustomNamedCurves.GetByNameLazy(name).Curve;
					Put(curve, name);
				}
			}
		}
	}

	private static HashMap<ECCurve, string> curveMap;

	internal sealed class HashMap_4 : HashMap<DerObjectIdentifier, string> {
		internal HashMap_4() {
			Init_();
		}

		private void Init_() {
			{
				for (Iterator<object> it = oidMap.KeySet().Iterator(); it.HasNext(); ) {
					string key = (string)it.Next();
					Put(oidMap.Get(key), key);
				}
			}
		}
	}

	public static DerObjectIdentifier GetByName(string sshName) {
		return (DerObjectIdentifier)oidMap.Get(sshName);
	}

	public static X9ECParameters GetParameters(string sshName) {
		return NistNamedCurves.GetByOid((DerObjectIdentifier)oidMap.Get(Strings.ToLowerCase(sshName)));
	}

	public static X9ECParameters GetParameters(DerObjectIdentifier oid) {
		return NistNamedCurves.GetByOid(oid);
	}

	public static string GetName(DerObjectIdentifier oid) {
		return (string)oidToName.Get(oid);
	}

	public static string GetNameForParameters(ECDomainParameters parameters) {
		if (parameters is ECNamedDomainParameters) {
			return GetName(((ECNamedDomainParameters)parameters).Name);
		}
		return GetNameForParameters(parameters.Curve);
	}

	public static string GetNameForParameters(ECCurve curve) {
		return (string)curveNameToSSHName.Get(curveMap.Get(curve));
	}

	static SshNamedCurves() {
		oidMap = Collections.UnmodifiableMap(new HashMap_1());
		curveNameToSSHName = Collections.UnmodifiableMap(new HashMap_2());
		curveMap = new HashMap_3();
		{
			oidToName = Collections.UnmodifiableMap(new HashMap_4());
		}
	}
}
