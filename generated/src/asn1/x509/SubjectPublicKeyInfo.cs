namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>The object that contains the public key stored in a certificate.</summary>
/// <remarks>
/// The getEncoded() method in the public keys in the JCE produces a DER
/// encoded one of these.
/// </remarks>
public partial class SubjectPublicKeyInfo : Asn1Encodable {
	private AlgorithmIdentifier algId;

	private DerBitString keyData;

	public static SubjectPublicKeyInfo GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static SubjectPublicKeyInfo GetInstance(object obj) {
		if (obj is SubjectPublicKeyInfo) {
			return (SubjectPublicKeyInfo)obj;
		}
		else if (obj != null) {
			return new SubjectPublicKeyInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public SubjectPublicKeyInfo(AlgorithmIdentifier algId, DerBitString publicKey) {
		this.keyData = publicKey;
		this.algId = algId;
	}

	public SubjectPublicKeyInfo(AlgorithmIdentifier algId, Asn1Encodable publicKey) {
		this.keyData = new DerBitString(publicKey);
		this.algId = algId;
	}

	public SubjectPublicKeyInfo(AlgorithmIdentifier algId, byte[] publicKey) {
		this.keyData = new DerBitString(publicKey);
		this.algId = algId;
	}

	/// <remarks>Deprecated. use SubjectPublicKeyInfo.getInstance()</remarks>
	public SubjectPublicKeyInfo(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		Enumeration<object> e = seq.Objects;
		this.algId = AlgorithmIdentifier.GetInstance(e.NextElement());
		this.keyData = DerBitString.GetInstance(e.NextElement());
	}

	public virtual AlgorithmIdentifier Algorithm {
		get {
			return algId;
		}
	}

	/// <returns>alg ID.</returns>
	/// <remarks>Deprecated. use getAlgorithm()</remarks>
	public virtual AlgorithmIdentifier AlgorithmID {
		get {
			return algId;
		}
	}

	/// <summary>
	/// for when the public key is an encoded object - if the bitstring
	/// can't be decoded this routine throws an IOException.
	/// </summary>
	/// <returns>the public key as an ASN.1 primitive.</returns>
	/// <remarks>
	/// Throws <c>IOException</c> - if the bit string doesn't represent a DER
	/// encoded object.
	/// </remarks>
	public virtual Asn1Object ParsePublicKey() {
		return Asn1Object.FromByteArray(keyData.Octets);
	}

	/// <summary>
	/// for when the public key is an encoded object - if the bitstring
	/// can't be decoded this routine throws an IOException.
	/// </summary>
	/// <value>the public key as an ASN.1 primitive.</value>
	/// <remarks>
	/// <para>Throws <c>IOException</c> - if the bit string doesn't represent a DER
	/// encoded object.</para><para>Deprecated. use parsePublicKey</para>
	/// </remarks>
	public virtual Asn1Object ParsedPublicKey {
		get {
			return Asn1Object.FromByteArray(keyData.Octets);
		}
	}

	/// <summary>for when the public key is raw bits.</summary>
	/// <returns>the public key as the raw bit string...</returns>
	public virtual DerBitString PublicKey {
		get {
			return keyData;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// SubjectPublicKeyInfo ::= SEQUENCE {
	///                          algorithm AlgorithmIdentifier,
	///                          publicKey BIT STRING }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(algId, keyData);
	}
}
