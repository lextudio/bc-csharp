namespace Org.BouncyCastle.Gpg.Keybox;

using Org.BouncyCastle.Sharpen;
using IKeyFingerPrintCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IKeyFingerPrintCalculator;
using PgpPublicKeyRing = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKeyRing;

/*
 * A PGP blob holds key material.
 */
public partial class PublicKeyRingBlob : KeyBlob {
	private readonly IKeyFingerPrintCalculator fingerPrintCalculator;

	private PublicKeyRingBlob(int @base, long length, BlobType type, int version, KeyBlob.KeyBlobContent content, IKeyFingerPrintCalculator fingerPrintCalculator) : base(@base, length, type, version, content) {
		this.fingerPrintCalculator = fingerPrintCalculator;
	}

	internal static Blob ParseContent(int @base, long length, BlobType type, int version, KeyBoxByteBuffer buffer, IKeyFingerPrintCalculator fingerPrintCalculator, IBlobVerifier blobVerifier) {
		KeyBlob.KeyBlobContent content = KeyBlob.KeyBlobContent.Parse(@base, length, buffer, blobVerifier);
		return new PublicKeyRingBlob(@base, length, type, version, content, fingerPrintCalculator);
	}

	/*
	 * Return the gpg public key ring from the key box blob.
	 *
	 * @return A new PGPPublicKeyRing based on the blobs raw data.
	 * @throws IOException if the data cannot be parsed.
	 * @throws IllegalStateException if the blob is not BlobType.OPEN_PGP_BLOB
	 */
	public virtual PgpPublicKeyRing GetPGPPublicKeyRing() {
		if (this.type == BlobType.OPEN_PGP_BLOB) {
			return new PgpPublicKeyRing(GetKeyBytes(), fingerPrintCalculator);
		}
		throw new System.InvalidOperationException("Blob is not PGP blob, it is " + type.Name());
	}
}
