namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using CborDecoder = Org.BouncyCastle.Cbor.CborDecoder;
using CborEncoder = Org.BouncyCastle.Cbor.CborEncoder;
using CborType = Org.BouncyCastle.Cbor.CborType;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using PrivateKeyInfo = Org.BouncyCastle.Asn1.Pkcs.PrivateKeyInfo;

/// <summary>A C509 private key structure (Section 3.6 of draft-ietf-cose-cbor-encoded-cert-21):</summary>
/// <remarks>
/// <code>
/// C509PrivateKey = [
///    C509PrivateKeyType: int,
///    subjectPrivateKeyAlgorithm: AlgorithmIdentifier,
///    subjectPrivateKey: any,
/// ]
/// </code>
/// For type 0 the subjectPrivateKey is the PrivateKey OCTET STRING value field of
/// RFC 5958 as a CBOR byte string; for type 1 it is a COSE_Key structure (RFC 9052),
/// carried here uninterpreted. The subjectPrivateKeyAlgorithm draws from the C509
/// Public Key Algorithms Registry (Section 8.15).
/// <para>
/// The structure transports secret material, so it is <c>Destroyable</c>: after
/// <see cref="C509PrivateKey.Destroy"/> the key bytes are zeroized and the accessors fail.</para>
/// </remarks>
public partial class C509PrivateKey : Destroyable {
	/// <summary>subjectPrivateKey is the RFC 5958 PrivateKey OCTET STRING value field as a byte string.</summary>
	public const int TypeAsymmetricKeyPackage = 0;

	/// <summary>subjectPrivateKey is a COSE_Key structure (RFC 9052) containing a private key.</summary>
	public const int TypeCoseKey = 1;

	private readonly int privateKeyType;

	private readonly C509AlgorithmIdentifier algorithm;

	private readonly byte[] subjectPrivateKeyItem;

	private volatile bool destroyed = false;

	private C509PrivateKey(int privateKeyType, C509AlgorithmIdentifier algorithm, byte[] subjectPrivateKeyItem) {
		this.privateKeyType = privateKeyType;
		this.algorithm = algorithm;
		this.subjectPrivateKeyItem = subjectPrivateKeyItem;
	}

	/// <summary>Parse a C509 private key structure from its CBOR encoding.</summary>
	public static C509PrivateKey GetInstance(byte[] encoding) {
		CborDecoder @in = new CborDecoder(encoding);
		int count = @in.ReadArrayHeader();
		if (count != 3) {
			throw new System.IO.IOException("C509PrivateKey array must have 3 elements");
		}
		C509PrivateKey key = Parse(@in);
		@in.ExpectEnd();
		return key;
	}

	internal static C509PrivateKey Parse(CborDecoder @in) {
		int type = @in.ReadInt();
		if (type != TypeAsymmetricKeyPackage && type != TypeCoseKey) {
			throw new System.IO.IOException("unsupported C509PrivateKeyType: " + type);
		}
		C509AlgorithmIdentifier algorithm = C509AlgorithmIdentifier.ParsePublicKeyAlgorithm(@in);
		byte[] item = @in.ReadEncodedItem();
		CborDecoder itemIn = new CborDecoder(item);
		if (type == TypeAsymmetricKeyPackage) {
			if (itemIn.PeekMajorType() != CborType.ByteString) {
				throw new System.IO.IOException("C509PrivateKey type 0 subjectPrivateKey must be a byte string");
			}
		}
		else {
			if (itemIn.PeekMajorType() != CborType.Map) {
				throw new System.IO.IOException("C509PrivateKey type 1 subjectPrivateKey must be a COSE_Key map");
			}
		}
		return new C509PrivateKey(type, algorithm, item);
	}

	/// <summary>
	/// Build a type 0 C509 private key from a PKCS#8 / RFC 5958 PrivateKeyInfo. The
	/// privateKeyAlgorithm becomes the subjectPrivateKeyAlgorithm and the PrivateKey
	/// OCTET STRING value field the subjectPrivateKey.
	/// </summary>
	public static C509PrivateKey FromPrivateKeyInfo(PrivateKeyInfo privateKeyInfo) {
		C509AlgorithmIdentifier algorithm = C509AlgorithmIdentifier.ForPublicKeyAlgorithm(privateKeyInfo.PrivateKeyAlgorithm);
		// getOctets() hands back the live array inside the PrivateKeyInfo - do not
		// modify it, only copy it into the CBOR item
		byte[] keyOctets = privateKeyInfo.PrivateKey.GetOctets();
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		(new CborEncoder(bOut)).WriteByteString(keyOctets);
		return new C509PrivateKey(TypeAsymmetricKeyPackage, algorithm, bOut.ToByteArray());
	}

	/// <summary>Return the PKCS#8 / RFC 5958 PrivateKeyInfo view of a type 0 C509 private key.</summary>
	/// <remarks>
	/// Throws <c>IllegalStateException</c> if this is a type 1 (COSE_Key) structure or the
	///         key has been destroyed.
	/// </remarks>
	public virtual PrivateKeyInfo ToPrivateKeyInfo() {
		CheckNotDestroyed();
		if (privateKeyType != TypeAsymmetricKeyPackage) {
			throw new System.InvalidOperationException("only a type 0 C509PrivateKey has a PrivateKeyInfo form");
		}
		// the PrivateKey OCTET STRING value field is carried opaque, so the
		// PrivateKeyInfo is assembled from components rather than re-encoded
		byte[] keyOctets = (new CborDecoder(subjectPrivateKeyItem)).ReadByteString();
		try {
			return PrivateKeyInfo.GetInstance(new DerSequence(new Asn1Encodable[] { new DerInteger(0), algorithm.ToX509AlgorithmIdentifier(), new DerOctetString(keyOctets) }));
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw Exceptions.IoException("unable to build PrivateKeyInfo", e);
		}
	}

	/// <summary>
	/// Return the private key type (<see cref="C509PrivateKey.TypeAsymmetricKeyPackage"/> or
	/// <see cref="C509PrivateKey.TypeCoseKey"/>).
	/// </summary>
	public virtual int PrivateKeyType {
		get {
			return privateKeyType;
		}
	}

	/// <summary>Return the subject private key algorithm.</summary>
	public virtual C509AlgorithmIdentifier SubjectPrivateKeyAlgorithm {
		get {
			return algorithm;
		}
	}

	/// <summary>Return the CBOR encoding of the subjectPrivateKey item - the key material.</summary>
	public virtual byte[] SubjectPrivateKeyEncoding {
		get {
			CheckNotDestroyed();
			return Arrays.Clone(subjectPrivateKeyItem);
		}
	}

	/// <summary>Return the complete CBOR encoding of this structure.</summary>
	public virtual byte[] Encoded {
		get {
			CheckNotDestroyed();
			ByteArrayOutputStream bOut = new ByteArrayOutputStream();
			CborEncoder @out = new CborEncoder(bOut);
			EncodeTo(@out);
			return bOut.ToByteArray();
		}
	}

	internal virtual void EncodeTo(CborEncoder @out) {
		CheckNotDestroyed();
		@out.WriteArrayHeader(3);
		@out.WriteInteger(privateKeyType);
		algorithm.EncodeTo(@out);
		@out.WriteEncoded(subjectPrivateKeyItem);
	}

	public virtual void Destroy() {
		destroyed = true;
		Arrays.Fill(subjectPrivateKeyItem, unchecked((byte)(0)));
	}

	public virtual bool IsDestroyed() {
		return destroyed;
	}

	private void CheckNotDestroyed() {
		if (destroyed) {
			throw new System.InvalidOperationException("C509PrivateKey has been destroyed");
		}
	}

	public override bool Equals(object o) {
		if ((object)o == (object)this) {
			return true;
		}
		if (!(o is C509PrivateKey)) {
			return false;
		}
		C509PrivateKey other = (C509PrivateKey)o;
		// the key material comparison is constant time, and the public terms are
		// combined with & so a mismatch cannot short-circuit around it
		return (privateKeyType == other.privateKeyType) & algorithm.Equals(other.algorithm) & Arrays.ConstantTimeAreEqual(subjectPrivateKeyItem, other.subjectPrivateKeyItem);
	}

	public override int GetHashCode() {
		// derived from public material only - never from the key bytes
		return privateKeyType ^ algorithm.GetHashCode();
	}

	public override string ToString() {
		return "C509PrivateKey[type=" + privateKeyType + "]";
	}
}
