namespace Org.BouncyCastle.Gpg.Keybox;

using Org.BouncyCastle.Sharpen;
using IKeyFingerPrintCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IKeyFingerPrintCalculator;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>
/// GnuPG keybox blob.
/// Based on:
/// </summary>
/// <seealso href="https://git.gnupg.org/cgi-bin/gitweb.cgi?p=gnupg.git;a=blob;f=kbx/keybox-blob.c;hb=HEAD"/>
public partial class Blob {
	protected static readonly byte[] magicBytes = Strings.ToByteArray("KBXf");

	protected readonly int @base;

	// position from start of keybox file.
	protected readonly long length;

	protected readonly BlobType type;

	protected readonly int version;

	protected Blob(int @base, long length, BlobType type, int version) {
		this.@base = @base;
		this.length = length;
		this.type = type;
		this.version = version;
	}

	/// <summary>
	/// Return an instance of a blob from the source.
	/// Will return null if no more blobs exist.
	/// </summary>
	/// <param name="source">The source, KeyBoxByteBuffer, ByteBuffer, byte[], InputStream or File.</param>
	/// <remarks>Throws <c>Exception</c></remarks>
	internal static Blob GetInstance(object source, IKeyFingerPrintCalculator keyFingerPrintCalculator, IBlobVerifier blobVerifier) {
		if (source == null) {
			throw new System.ArgumentException("Cannot take get instance of null");
		}
		KeyBoxByteBuffer buffer = KeyBoxByteBuffer.Wrap(source);
		for (; ; ) {
			if (!buffer.HasRemaining()) {
				return null;
			}
			int @base = buffer.Position();
			long len = buffer.U32();
			BlobType type = BlobType.FromByte(buffer.U8());
			int version = buffer.U8();
			switch (type.Ordinal()) {
			case 0 /* EMPTY_BLOB */:
				// An empty blob is a free/deleted slot occupying len bytes - it is NOT
				// end-of-file, so skip past it and continue with the following blobs (a keybox
				// written by gnupg can carry an empty blob between real ones); github #2343.
				// The header just read is 6 bytes (u32 length + u8 type + u8 version), so a
				// well-formed blob has next = base + len >= base + 6 = the current position. A
				// header-only empty blob (len == 6) is legal and must be skipped; only a length
				// that would move the position backwards (len < 6, failing to advance / spinning
				// forever) or point beyond the buffer is malformed.
				long next = @base + len;
				if (next < buffer.Position() || next > (buffer.Position() + buffer.Remaining())) {
					return null;
				}
				buffer.Position((int)next);
				continue;
			case 1 /* FIRST_BLOB */:
				return FirstBlob.ParseContent(@base, len, type, version, buffer);
			case 3 /* X509_BLOB */:
				return CertificateBlob.ParseContent(@base, len, type, version, buffer, blobVerifier);
			case 2 /* OPEN_PGP_BLOB */:
				return PublicKeyRingBlob.ParseContent(@base, len, type, version, buffer, keyFingerPrintCalculator, blobVerifier);
			}
			return null;
		}
	}

	public virtual BlobType GetType() {
		return type;
	}

	public virtual int Version {
		get {
			return version;
		}
	}
}
