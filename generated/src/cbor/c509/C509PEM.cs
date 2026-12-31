namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using CborDecoder = Org.BouncyCastle.Cbor.CborDecoder;
using CborEncoder = Org.BouncyCastle.Cbor.CborEncoder;

/// <summary>A C509PEM structure (Section 3.6 of draft-ietf-cose-cbor-encoded-cert-21):</summary>
/// <remarks>
/// <code>
/// C509PEM = [ C509PrivateKey, COSE_C509 / null ]
/// </code>
/// pairing a private key with the certificates for the corresponding public key.
/// Destroying a C509PEM destroys the private key it holds.
/// </remarks>
public partial class C509pem : Destroyable {
	private readonly C509PrivateKey privateKey;

	private readonly C509Certificate[] certificates;

	/// <summary>Base constructor.</summary>
	/// <param name="privateKey">the private key.</param>
	/// <param name="certificates">the certificates for the corresponding public key, or null.</param>
	public C509pem(C509PrivateKey privateKey, C509Certificate[] certificates) {
		if (privateKey == null) {
			throw new System.ArgumentNullException(null, "'privateKey' cannot be null");
		}
		this.privateKey = privateKey;
		this.certificates = certificates == null ? null : (C509Certificate[])((C509Certificate[])certificates.Clone());
	}

	/// <summary>Parse a C509PEM structure from its CBOR encoding.</summary>
	public static C509pem GetInstance(byte[] encoding) {
		CborDecoder @in = new CborDecoder(encoding);
		int count = @in.ReadArrayHeader();
		if (count != 2) {
			throw new System.IO.IOException("C509PEM array must have 2 elements");
		}
		int keyFields = @in.ReadArrayHeader();
		if (keyFields != 3) {
			throw new System.IO.IOException("C509PrivateKey array must have 3 elements");
		}
		C509PrivateKey privateKey = C509PrivateKey.Parse(@in);
		C509Certificate[] certificates = null;
		if (@in.NextIsNull()) {
			@in.ReadNull();
		}
		else {
			certificates = Cosec509.Decode(@in);
		}
		@in.ExpectEnd();
		return new C509pem(privateKey, certificates);
	}

	/// <summary>Return the complete CBOR encoding of this structure.</summary>
	public virtual byte[] Encoded {
		get {
			ByteArrayOutputStream bOut = new ByteArrayOutputStream();
			CborEncoder @out = new CborEncoder(bOut);
			@out.WriteArrayHeader(2);
			privateKey.EncodeTo(@out);
			if (certificates == null) {
				@out.WriteNull();
			}
			else {
				Cosec509.EncodeTo(@out, certificates);
			}
			return bOut.ToByteArray();
		}
	}

	/// <summary>Return the private key.</summary>
	public virtual C509PrivateKey PrivateKey {
		get {
			return privateKey;
		}
	}

	/// <summary>Return the certificates, or null if none were carried.</summary>
	public virtual C509Certificate[] Certificates {
		get {
			return certificates == null ? null : (C509Certificate[])((C509Certificate[])certificates.Clone());
		}
	}

	public virtual void Destroy() {
		privateKey.Destroy();
	}

	public virtual bool IsDestroyed() {
		return privateKey.IsDestroyed();
	}
}
