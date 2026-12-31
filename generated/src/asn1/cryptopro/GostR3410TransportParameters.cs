namespace Org.BouncyCastle.Asn1.CryptoPro;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using SubjectPublicKeyInfo = Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo;

/// <summary>
/// <code>
/// GostR3410-TransportParameters ::= SEQUENCE {
///        encryptionParamSet   OBJECT IDENTIFIER,
///        ephemeralPublicKey   [0] IMPLICIT SubjectPublicKeyInfo OPTIONAL,
///        ukm                  OCTET STRING
/// }
/// </code>
/// </summary>
public partial class GostR3410TransportParameters : Asn1Encodable {
	private readonly DerObjectIdentifier encryptionParamSet;

	private readonly SubjectPublicKeyInfo ephemeralPublicKey;

	private readonly byte[] ukm;

	public GostR3410TransportParameters(DerObjectIdentifier encryptionParamSet, SubjectPublicKeyInfo ephemeralPublicKey, byte[] ukm) {
		this.encryptionParamSet = encryptionParamSet;
		this.ephemeralPublicKey = ephemeralPublicKey;
		this.ukm = Arrays.Clone(ukm);
	}

	private GostR3410TransportParameters(Asn1Sequence seq) {
		if (seq.Count == 2) {
			this.encryptionParamSet = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
			this.ukm = Asn1OctetString.GetInstance(seq.GetObjectAt(1)).Octets;
			this.ephemeralPublicKey = null;
		}
		else if (seq.Count == 3) {
			this.encryptionParamSet = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
			this.ephemeralPublicKey = SubjectPublicKeyInfo.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(1), IBerTags.ContextSpecific, 0), false);
			this.ukm = Asn1OctetString.GetInstance(seq.GetObjectAt(2)).Octets;
		}
		else {
			throw new System.ArgumentException("unknown sequence length: " + seq.Count);
		}
	}

	public static GostR3410TransportParameters GetInstance(object obj) {
		if (obj is GostR3410TransportParameters) {
			return (GostR3410TransportParameters)obj;
		}
		if (obj != null) {
			return new GostR3410TransportParameters(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static GostR3410TransportParameters GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return new GostR3410TransportParameters(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public virtual DerObjectIdentifier EncryptionParamSet {
		get {
			return encryptionParamSet;
		}
	}

	public virtual SubjectPublicKeyInfo EphemeralPublicKey {
		get {
			return ephemeralPublicKey;
		}
	}

	public virtual byte[] Ukm {
		get {
			return Arrays.Clone(ukm);
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(encryptionParamSet);
		if (ephemeralPublicKey != null) {
			v.Add(new DerTaggedObject(false, 0, ephemeralPublicKey));
		}
		v.Add(new DerOctetString(ukm));
		return new DerSequence(v);
	}
}
