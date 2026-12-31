namespace Org.BouncyCastle.Asn1.Misc;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class Cast5CbcParameters : Asn1Encodable {
	internal DerInteger keyLength;

	internal Asn1OctetString iv;

	public static Cast5CbcParameters GetInstance(object o) {
		if (o is Cast5CbcParameters) {
			return (Cast5CbcParameters)o;
		}
		else if (o != null) {
			return new Cast5CbcParameters(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public Cast5CbcParameters(byte[] iv, int keyLength) {
		this.iv = new DerOctetString(Arrays.Clone(iv));
		this.keyLength = DerInteger.ValueOf(keyLength);
	}

	private Cast5CbcParameters(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		iv = Asn1OctetString.GetInstance(seq.GetObjectAt(0));
		keyLength = DerInteger.GetInstance(seq.GetObjectAt(1));
	}

	public virtual global::Org.BouncyCastle.Asn1.Asn1OctetString IV {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToOctets(Arrays.Clone(iv.GetOctets()));
		}
	}

	public virtual int KeyLength {
		get {
			return keyLength.IntValueExact;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// cast5CBCParameters ::= SEQUENCE {
	///                           iv         OCTET STRING DEFAULT 0,
	///                                  -- Initialization vector
	///                           keyLength  INTEGER
	///                                  -- Key length, in bits
	///                      }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(iv, keyLength);
	}
}
