namespace Org.BouncyCastle.Internal.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary><see href="https://tools.ietf.org/html/rfc5084">RFC 5084</see>: CCMParameters object.</summary>
/// <remarks>
/// <code>
///  CCMParameters ::= SEQUENCE {
///    aes-nonce        OCTET STRING, -- recommended size is 12 octets
///    aes-ICVlen       AES-CCM-ICVlen DEFAULT 12 }
/// </code>
/// </remarks>
public partial class CcmParameters : Asn1Encodable {
	private const int DEFAULT_ICVLEN = 12;

	private byte[] nonce;

	private int icvLen;

	/// <summary>Return an CCMParameters object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="CcmParameters"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with CCMParameters structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
	public static CcmParameters GetInstance(object obj) {
		if (obj is CcmParameters) {
			return (CcmParameters)obj;
		}
		else if (obj != null) {
			return new CcmParameters(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private CcmParameters(Asn1Sequence seq) {
		int count = seq.Count;
		if (count < 1 || count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + count);
		}
		this.nonce = Asn1OctetString.GetInstance(seq.GetObjectAt(0)).Octets;
		DerInteger icvLen = seq.Count < 2 ? null : DerInteger.GetInstance(seq.GetObjectAt(1));
		this.icvLen = ValidateICVLen(icvLen == null ? DEFAULT_ICVLEN : icvLen.IntValueExact);
	}

	public CcmParameters(byte[] nonce, int icvLen) {
		this.nonce = Arrays.Clone(nonce);
		this.icvLen = ValidateICVLen(icvLen);
	}

	public virtual byte[] Nonce {
		get {
			return Arrays.Clone(nonce);
		}
	}

	public virtual int IcvLen {
		get {
			return icvLen;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(new DerOctetString(nonce));
		if (icvLen != DEFAULT_ICVLEN) {
			v.Add(DerInteger.ValueOf(icvLen));
		}
		return new DerSequence(v);
	}

	// RFC 5084: AES-CCM-ICVlen ::= INTEGER (4 | 6 | 8 | 10 | 12 | 14 | 16)
	private static int ValidateICVLen(int icvLen) {
		if (icvLen < 4 || icvLen > 16 || (icvLen & 1) != 0) {
			throw new System.ArgumentException("Invalid ICV length: " + icvLen);
		}
		return icvLen;
	}
}
