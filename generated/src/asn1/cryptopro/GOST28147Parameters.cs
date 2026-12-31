namespace Org.BouncyCastle.Asn1.CryptoPro;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>ASN.1 algorithm identifier parameters for GOST-28147</summary>
public partial class Gost28147Parameters : Asn1Encodable {
	private Asn1OctetString iv;

	private DerObjectIdentifier paramSet;

	public static Gost28147Parameters GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static Gost28147Parameters GetInstance(object obj) {
		if (obj is Gost28147Parameters) {
			return (Gost28147Parameters)obj;
		}
		if (obj != null) {
			return new Gost28147Parameters(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public Gost28147Parameters(global::Org.BouncyCastle.Asn1.Asn1OctetString iv, DerObjectIdentifier paramSet) {
		byte[] iv_ = Org.BouncyCastle.Sharpen.NetTypes.ToBytes(iv);
		this.iv = new DerOctetString(Arrays.Clone(iv_));
		this.paramSet = paramSet;
	}

	private Gost28147Parameters(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		iv = Asn1OctetString.GetInstance(seq.GetObjectAt(0));
		paramSet = DerObjectIdentifier.GetInstance(seq.GetObjectAt(1));
	}

	/// <summary>
	/// <code>
	/// Gost28147-89-Parameters ::=
	///               SEQUENCE {
	///                       iv                   Gost28147-89-IV,
	///                       encryptionParamSet   OBJECT IDENTIFIER
	///                }
	///
	///   Gost28147-89-IV ::= OCTET STRING (SIZE (8))
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(iv, paramSet);
	}

	/// <summary>Return the OID representing the sBox to use.</summary>
	/// <returns>the sBox OID.</returns>
	public virtual DerObjectIdentifier EncryptionParamSet {
		get {
			return paramSet;
		}
	}

	/// <summary>Return the initialisation vector to use.</summary>
	/// <returns>the IV.</returns>
	public virtual global::Org.BouncyCastle.Asn1.Asn1OctetString IV {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToOctets(Arrays.Clone(iv.GetOctets()));
		}
	}
}
