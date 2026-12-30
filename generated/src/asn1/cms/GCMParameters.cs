namespace Org.BouncyCastle.Asn1.Cms;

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
using Properties = Org.BouncyCastle.Utilities.Properties;

/*
 * <a href="https://tools.ietf.org/html/rfc5084">RFC 5084</a>: GCMParameters object.
 * <p>
 * <pre>
GCMParameters ::= SEQUENCE {
aes-nonce        OCTET STRING, -- recommended size is 12 octets
aes-ICVlen       AES-GCM-ICVlen DEFAULT 12 }
 * </pre>
 */
public partial class GcmParameters : Asn1Encodable {
	private const int DEFAULT_ICVLEN = 12;

	private byte[] nonce;

	private int icvLen;

	/*
	 * Return an GCMParameters object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link org.bouncycastle.asn1.cms.GCMParameters} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence#getInstance(Object) ASN1Sequence} input formats with GCMParameters structure inside
	 * </ul>
	 *
	 * @param obj the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static GcmParameters GetInstance(object obj) {
		if (obj is GcmParameters) {
			return (GcmParameters)obj;
		}
		else if (obj != null) {
			return new GcmParameters(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private GcmParameters(Asn1Sequence seq) {
		int count = seq.Count;
		if (count < 1 || count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + count);
		}
		this.nonce = Asn1OctetString.GetInstance(seq.GetObjectAt(0)).GetOctets();
		DerInteger icvLen = seq.Count < 2 ? null : DerInteger.GetInstance(seq.GetObjectAt(1));
		this.icvLen = ValidateICVLen(icvLen == null ? DEFAULT_ICVLEN : icvLen.IntValueExact);
	}

	public GcmParameters(byte[] nonce, int icvLen) {
		this.nonce = Arrays.Clone(nonce);
		this.icvLen = ValidateICVLen(icvLen);
	}

	public virtual byte[] GetNonce() {
		return Arrays.Clone(nonce);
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

	// RFC 5084: AES-GCM-ICVlen ::= INTEGER (12 | 13 | 14 | 15 | 16). The lower bound relaxes to the
	// NIST SP 800-38D minimum of 4 octets (32 bits) when Properties.GCM_ALLOW_SHORT_TAGS is set.
	private static int ValidateICVLen(int icvLen) {
		int minLen = Properties.IsOverrideSet(Properties.GCM_ALLOW_SHORT_TAGS) ? 4 : 12;
		if (icvLen < minLen || icvLen > 16) {
			throw new System.ArgumentException("Invalid ICV length: " + icvLen);
		}
		return icvLen;
	}
}
