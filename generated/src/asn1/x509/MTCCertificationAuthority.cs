namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// ASN.1 structure for the <c>id-pe-mtcCertificationAuthority-SHA256</c>
/// extension defined in Section 5.5 of draft-ietf-plants-merkle-tree-certs:
/// </summary>
/// <remarks>
/// <code>
/// -- This is 2^48, the minimum possible serial number in this protocol.
/// mtcMinSerial INTEGER ::= 281474976710656
///
/// -- This is 2^64-1, the maximum possible serial number in this protocol.
/// mtcMaxSerial INTEGER ::= 18446744073709551615
///
/// MTCCertificationAuthority ::= SEQUENCE {
///     sigAlg    AlgorithmIdentifier{SIGNATURE-ALGORITHM, {...}},
///     minSerial INTEGER (mtcMinSerial..mtcMaxSerial),
///     maxSerial INTEGER (mtcMinSerial..mtcMaxSerial)
/// }
/// </code>
///
/// <para><c>sigAlg</c> is the CA cosigner's signature algorithm. <c>minSerial</c>
/// and <c>maxSerial</c> are the inclusive bounds of the cert serial range this
/// CA is authorized for; per Section 6.2 of the draft a serial encodes the log
/// number in its upper 16 bits and the entry index in the lower 48 bits (a
/// 64-bit value), so the range can constrain either. The hash function used by
/// the CA's issuance logs is not a field of the structure: it is identified by
/// the extension type, <c>id-pe-mtcCertificationAuthority-SHA256</c> for
/// SHA-256 (draft-06 moved it out of the structure and into the OID).</para>
/// </remarks>
public partial class MtcCertificationAuthority : Asn1Encodable {
	/// <summary>
	/// <c>mtcMinSerial</c> - the smallest legal serial, 2^48, which is entry 0 of
	/// log 1 (log number 0 is not used).
	/// </summary>
	public static readonly BigInteger MIN_SERIAL = BigIntegers.One.ShiftLeft(48);

	/// <summary>
	/// <c>mtcMaxSerial</c> - the largest legal serial, 2^64 - 1 (a serial is the
	/// 64-bit composition of a 16-bit log number and a 48-bit entry index).
	/// </summary>
	public static readonly BigInteger MAX_SERIAL = BigIntegers.One.ShiftLeft(64).Subtract(BigIntegers.One);

	private readonly AlgorithmIdentifier sigAlg;

	private readonly BigInteger minSerial;

	private readonly BigInteger maxSerial;

	public static MtcCertificationAuthority GetInstance(object obj) {
		if (obj is MtcCertificationAuthority) {
			return (MtcCertificationAuthority)obj;
		}
		if (obj != null) {
			return new MtcCertificationAuthority(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	/// <summary>
	/// Convenience constructor that wraps the algorithm OID in a parameterless
	/// <see cref="AlgorithmIdentifier"/>. Equivalent to
	/// <see cref="MtcCertificationAuthority"/>
	/// with <c>new AlgorithmIdentifier(sigAlgOid)</c>.
	/// </summary>
	public MtcCertificationAuthority(DerObjectIdentifier sigAlgOid, BigInteger minSerial, BigInteger maxSerial) : this(sigAlgOid != null ? new AlgorithmIdentifier(sigAlgOid) : null, minSerial, maxSerial) {
	}

	public MtcCertificationAuthority(AlgorithmIdentifier sigAlg, BigInteger minSerial, BigInteger maxSerial) {
		if (sigAlg == null) {
			throw new System.ArgumentNullException(null, "sigAlg cannot be null");
		}
		CheckSerialRange(minSerial, maxSerial);
		this.sigAlg = sigAlg;
		this.minSerial = minSerial;
		this.maxSerial = maxSerial;
	}

	private MtcCertificationAuthority(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("MTCCertificationAuthority must be a SEQUENCE of 3 elements, got " + seq.Count);
		}
		this.sigAlg = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(0));
		this.minSerial = DerInteger.GetInstance(seq.GetObjectAt(1)).Value;
		this.maxSerial = DerInteger.GetInstance(seq.GetObjectAt(2)).Value;
		CheckSerialRange(minSerial, maxSerial);
	}

	private static void CheckSerialRange(BigInteger minSerial, BigInteger maxSerial) {
		if (minSerial == null) {
			throw new System.ArgumentNullException(null, "minSerial cannot be null");
		}
		if (maxSerial == null) {
			throw new System.ArgumentNullException(null, "maxSerial cannot be null");
		}
		if (minSerial.CompareTo(MIN_SERIAL) < 0 || minSerial.CompareTo(MAX_SERIAL) > 0) {
			throw new System.ArgumentException("minSerial out of range [2^48, 2^64-1]: " + minSerial);
		}
		if (maxSerial.CompareTo(MIN_SERIAL) < 0 || maxSerial.CompareTo(MAX_SERIAL) > 0) {
			throw new System.ArgumentException("maxSerial out of range [2^48, 2^64-1]: " + maxSerial);
		}
		if (minSerial.CompareTo(maxSerial) > 0) {
			throw new System.ArgumentException("minSerial (" + minSerial + ") must not exceed maxSerial (" + maxSerial + ")");
		}
	}

	public virtual AlgorithmIdentifier SigAlg {
		get {
			return sigAlg;
		}
	}

	public virtual BigInteger MinSerial {
		get {
			return minSerial;
		}
	}

	public virtual BigInteger MaxSerial {
		get {
			return maxSerial;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(sigAlg);
		v.Add(new DerInteger(minSerial));
		v.Add(new DerInteger(maxSerial));
		return new DerSequence(v);
	}
}
