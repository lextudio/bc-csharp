namespace Org.BouncyCastle.Asn1.CryptoPro;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// <code>
/// Gost28147-89-EncryptedKey ::=   SEQUENCE {
///       encryptedKey         Gost28147-89-Key,
///       maskKey              [0] IMPLICIT Gost28147-89-Key
///                                 OPTIONAL,
///       macKey               Gost28147-89-MAC
/// }
/// </code>
/// </summary>
public partial class Gost2814789EncryptedKey : Asn1Encodable {
	private readonly byte[] encryptedKey;

	private readonly byte[] maskKey;

	private readonly byte[] macKey;

	private Gost2814789EncryptedKey(Asn1Sequence seq) {
		if (seq.Count == 2) {
			encryptedKey = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(0)).GetOctets());
			macKey = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(1)).GetOctets());
			maskKey = null;
		}
		else if (seq.Count == 3) {
			encryptedKey = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(0)).GetOctets());
			maskKey = Arrays.Clone(Asn1OctetString.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(1), IBerTags.ContextSpecific, 0), false).GetOctets());
			macKey = Arrays.Clone(Asn1OctetString.GetInstance(seq.GetObjectAt(2)).GetOctets());
		}
		else {
			throw new System.ArgumentException("unknown sequence length: " + seq.Count);
		}
	}

	public Gost2814789EncryptedKey(byte[] encryptedKey, byte[] macKey) : this(encryptedKey, null, macKey) {
	}

	public Gost2814789EncryptedKey(byte[] encryptedKey, byte[] maskKey, byte[] macKey) {
		this.encryptedKey = Arrays.Clone(encryptedKey);
		this.maskKey = Arrays.Clone(maskKey);
		this.macKey = Arrays.Clone(macKey);
	}

	public static Gost2814789EncryptedKey GetInstance(object obj) {
		if (obj is Gost2814789EncryptedKey) {
			return (Gost2814789EncryptedKey)obj;
		}
		if (obj != null) {
			return new Gost2814789EncryptedKey(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual byte[] EncryptedKey {
		get {
			return Arrays.Clone(encryptedKey);
		}
	}

	public virtual byte[] MaskKey {
		get {
			return Arrays.Clone(maskKey);
		}
	}

	public virtual byte[] MacKey {
		get {
			return Arrays.Clone(macKey);
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(new DerOctetString(encryptedKey));
		if (maskKey != null) {
			v.Add(new DerTaggedObject(false, 0, new DerOctetString(encryptedKey)));
		}
		v.Add(new DerOctetString(macKey));
		return new DerSequence(v);
	}
}
