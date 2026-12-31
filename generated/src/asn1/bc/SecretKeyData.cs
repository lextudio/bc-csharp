namespace Org.BouncyCastle.Asn1.BC;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
///     SecretKeyData ::= SEQUENCE {
///         keyAlgorithm OBJECT IDENTIFIER,
///         keyBytes OCTET STRING
///     }
/// </code>
/// </summary>
public partial class SecretKeyData : Asn1Encodable {
	private readonly DerObjectIdentifier keyAlgorithm;

	private readonly Asn1OctetString keyBytes;

	public SecretKeyData(DerObjectIdentifier keyAlgorithm, byte[] keyBytes) {
		this.keyAlgorithm = keyAlgorithm;
		this.keyBytes = new DerOctetString(Arrays.Clone(keyBytes));
	}

	private SecretKeyData(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.keyAlgorithm = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		this.keyBytes = Asn1OctetString.GetInstance(seq.GetObjectAt(1));
	}

	public static SecretKeyData GetInstance(object o) {
		if (o is SecretKeyData) {
			return (SecretKeyData)o;
		}
		else if (o != null) {
			return new SecretKeyData(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual byte[] KeyBytes {
		get {
			return Arrays.Clone(keyBytes.GetOctets());
		}
	}

	public virtual DerObjectIdentifier KeyAlgorithm {
		get {
			return keyAlgorithm;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(keyAlgorithm, keyBytes);
	}
}
