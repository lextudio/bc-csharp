namespace Org.BouncyCastle.Asn1.Smime;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;

public partial class SmimeCapability : Asn1Encodable {
	/// <summary>general preferences</summary>
	public static readonly DerObjectIdentifier PreferSignedData = IPkcsObjectIdentifiers.PreferSignedData;

	public static readonly DerObjectIdentifier CannotDecryptAny = IPkcsObjectIdentifiers.CannotDecryptAny;

	public static readonly DerObjectIdentifier SmimeCapabilitiesVersions = IPkcsObjectIdentifiers.SmimeCapabilitiesVersions;

	/// <summary>encryption algorithms preferences</summary>
	public static readonly DerObjectIdentifier DesCbc = new DerObjectIdentifier("1.3.14.3.2.7");

	public static readonly DerObjectIdentifier DesEde3Cbc = IPkcsObjectIdentifiers.DesEde3Cbc;

	public static readonly DerObjectIdentifier RC2Cbc = IPkcsObjectIdentifiers.RC2Cbc;

	public static readonly DerObjectIdentifier aES128_CBC = INistObjectIdentifiers.IdAes128Cbc;

	public static readonly DerObjectIdentifier aES192_CBC = INistObjectIdentifiers.IdAes192Cbc;

	public static readonly DerObjectIdentifier aES256_CBC = INistObjectIdentifiers.IdAes256Cbc;

	private DerObjectIdentifier capabilityID;

	private Asn1Encodable parameters;

	public SmimeCapability(Asn1Sequence seq) {
		capabilityID = (DerObjectIdentifier)seq.GetObjectAt(0);
		if (seq.Count > 1) {
			parameters = (Asn1Object)seq.GetObjectAt(1);
		}
	}

	public SmimeCapability(DerObjectIdentifier capabilityID, Asn1Encodable parameters) {
		this.capabilityID = capabilityID;
		this.parameters = parameters;
	}

	public static SmimeCapability GetInstance(object obj) {
		if (obj == null || obj is SmimeCapability) {
			return (SmimeCapability)obj;
		}
		if (obj is Asn1Sequence) {
			return new SmimeCapability((Asn1Sequence)obj);
		}
		throw new System.ArgumentException("Invalid SMIMECapability");
	}

	public virtual DerObjectIdentifier CapabilityID {
		get {
			return capabilityID;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Asn1Object Parameters {
		get {
			return (global::Org.BouncyCastle.Asn1.Asn1Object)(parameters);
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// SMIMECapability ::= SEQUENCE {
	///     capabilityID OBJECT IDENTIFIER,
	///     parameters ANY DEFINED BY capabilityID OPTIONAL
	/// }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(capabilityID);
		if (parameters != null) {
			v.Add(parameters);
		}
		return new DerSequence(v);
	}
}
