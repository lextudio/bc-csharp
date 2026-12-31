namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// PollReqContent ::= SEQUENCE OF SEQUENCE {
/// certReqId    INTEGER }
/// </summary>
public partial class PollReqContent : Asn1Encodable {
	private readonly Asn1Sequence content;

	private PollReqContent(Asn1Sequence seq) {
		content = seq;
	}

	/// <summary>Create a pollReqContent for a single certReqId.</summary>
	/// <param name="certReqId">the certificate request ID.</param>
	public PollReqContent(DerInteger certReqId) : this(new DerSequence(new DerSequence(certReqId))) {
	}

	/// <summary>Create a pollReqContent for a multiple certReqIds.</summary>
	/// <param name="certReqIds">the certificate request IDs.</param>
	public PollReqContent(DerInteger[] certReqIds) : this(new DerSequence(IntsToSequence(certReqIds))) {
	}

	/// <summary>Create a pollReqContent for a single certReqId.</summary>
	/// <param name="certReqId">the certificate request ID.</param>
	public PollReqContent(BigInteger certReqId) : this(new DerInteger(certReqId)) {
	}

	/// <summary>Create a pollReqContent for a multiple certReqIds.</summary>
	/// <param name="certReqIds">the certificate request IDs.</param>
	public PollReqContent(BigInteger[] certReqIds) : this(IntsToASN1(certReqIds)) {
	}

	public static PollReqContent GetInstance(object o) {
		if (o is PollReqContent) {
			return (PollReqContent)o;
		}
		if (o != null) {
			return new PollReqContent(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	private static DerInteger[] SequenceToASN1IntegerArray(Asn1Sequence seq) {
		DerInteger[] result = new DerInteger[seq.Count];
		for (int i = 0; i != result.Length; i++) {
			result[i] = DerInteger.GetInstance(seq.GetObjectAt(i));
		}
		return result;
	}

	private static DerSequence[] IntsToSequence(DerInteger[] ids) {
		DerSequence[] result = new DerSequence[ids.Length];
		for (int i = 0; i != result.Length; i++) {
			result[i] = new DerSequence(ids[i]);
		}
		return result;
	}

	private static DerInteger[] IntsToASN1(BigInteger[] ids) {
		DerInteger[] result = new DerInteger[ids.Length];
		for (int i = 0; i != result.Length; i++) {
			result[i] = new DerInteger(ids[i]);
		}
		return result;
	}

	public virtual DerInteger[][] CertReqIDs {
		get {
			DerInteger[][] result = new DerInteger[content.Count][];
			for (int i = 0; i != result.Length; i++) {
				result[i] = SequenceToASN1IntegerArray((Asn1Sequence)content.GetObjectAt(i));
			}
			return result;
		}
	}

	public virtual BigInteger[] CertReqIDValues {
		get {
			BigInteger[] result = new BigInteger[content.Count];
			for (int i = 0; i != result.Length; i++) {
				result[i] = DerInteger.GetInstance(Asn1Sequence.GetInstance(content.GetObjectAt(i)).GetObjectAt(0)).Value;
			}
			return result;
		}
	}

	/// <summary>
	/// <code>
	/// PollReqContent ::= SEQUENCE OF SEQUENCE {
	///                        certReqId              INTEGER
	/// }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		return content;
	}
}
