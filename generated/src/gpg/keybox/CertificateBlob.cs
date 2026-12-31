namespace Org.BouncyCastle.Gpg.Keybox;

using Org.BouncyCastle.Sharpen;

/// <summary>A PGP blob holds key material.</summary>
public partial class CertificateBlob : KeyBlob {
	private CertificateBlob(int @base, long length, BlobType type, int version, KeyBlob.KeyBlobContent content) : base(@base, length, type, version, content) {
	}

	internal static Blob ParseContent(int @base, long length, BlobType type, int version, KeyBoxByteBuffer buffer, IBlobVerifier blobVerifier) {
		KeyBlob.KeyBlobContent content = KeyBlob.KeyBlobContent.Parse(@base, length, buffer, blobVerifier);
		return new CertificateBlob(@base, length, type, version, content);
	}

	/// <summary>Return the encoded certificate.</summary>
	/// <remarks>
	/// <para>
	/// This is the raw certificate data, if you are using the JCA then you can
	/// convert it back to an X509 Certificate using.
	/// </para><para>
	/// Example:
	/// byte[] certData = keyBlob.getEncodedCertificate();
	/// CertificateFactory factory = CertificateFactory.getInstance("X509");
	/// certificate = factory.generateCertificate(new ByteArrayInputStream(certData));</para>
	/// </remarks>
	public virtual byte[] EncodedCertificate {
		get {
			return KeyBytes;
		}
	}
}
