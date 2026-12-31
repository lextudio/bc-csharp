namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5652#section-6.2.2">RFC 5652</see>:
/// Content encryption key delivery mechanisms.
/// </summary>
/// <remarks>
/// <code>
/// OriginatorPublicKey ::= SEQUENCE {
///     algorithm AlgorithmIdentifier,
///     publicKey BIT STRING
/// }
/// </code>
/// </remarks>
public partial class OriginatorPublicKey : Asn1Encodable {
	private AlgorithmIdentifier algorithm;

	private DerBitString publicKey;

	public OriginatorPublicKey(AlgorithmIdentifier algorithm, byte[] publicKey) {
		this.algorithm = algorithm;
		this.publicKey = new DerBitString(publicKey);
	}

	public OriginatorPublicKey(AlgorithmIdentifier algorithm, DerBitString publicKey) {
		this.algorithm = algorithm;
		this.publicKey = publicKey;
	}

	private OriginatorPublicKey(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("expected sequence size of 2");
		}
		algorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(0));
		publicKey = (DerBitString)seq.GetObjectAt(1);
	}

	/// <summary>Return an OriginatorPublicKey object from a tagged object.</summary>
	/// <param name="obj">the tagged object holding the object we want.</param>
	/// <param name="explicit">
	/// true if the object is meant to be explicitly
	///              tagged false otherwise.
	/// </param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the object held by the
	///          tagged object cannot be converted.
	/// </remarks>
	public static OriginatorPublicKey GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return new OriginatorPublicKey(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/// <summary>Return an OriginatorPublicKey object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="OriginatorPublicKey"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with OriginatorPublicKey structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
	public static OriginatorPublicKey GetInstance(object obj) {
		if (obj is OriginatorPublicKey) {
			return (OriginatorPublicKey)obj;
		}
		if (obj != null) {
			return new OriginatorPublicKey(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual AlgorithmIdentifier Algorithm {
		get {
			return algorithm;
		}
	}

	/// <remarks>Deprecated. Use <see cref="OriginatorPublicKey.PublicKeyData"/> instead.</remarks>
	public virtual DerBitString PublicKey {
		get {
			return DerBitString.Convert(publicKey);
		}
	}

	public virtual DerBitString PublicKeyData {
		get {
			return publicKey;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(algorithm, publicKey);
	}
}
