namespace Org.BouncyCastle.Gpg.Keybox;

using Org.BouncyCastle.Sharpen;
using IKeyFingerPrintCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IKeyFingerPrintCalculator;

/// <summary>KeyBox provides an implementation of the PGP keybox.</summary>
public partial class KeyBox {
	private readonly FirstBlob firstBlob;

	private readonly List<KeyBlob> keyBlobs;

	public KeyBox(InputStream input, IKeyFingerPrintCalculator keyFingerPrintCalculator, IBlobVerifier blobVerifier) : this(KeyBoxByteBuffer.Wrap(input), keyFingerPrintCalculator, blobVerifier) {
	}

	public KeyBox(byte[] encoding, IKeyFingerPrintCalculator keyFingerPrintCalculator, IBlobVerifier blobVerifier) : this(KeyBoxByteBuffer.Wrap(encoding), keyFingerPrintCalculator, blobVerifier) {
	}

	private KeyBox(KeyBoxByteBuffer buffer, IKeyFingerPrintCalculator keyFingerPrintCalculator, IBlobVerifier blobVerifier) {
		Blob blob = Blob.GetInstance(buffer, keyFingerPrintCalculator, blobVerifier);
		if (blob == null) {
			throw new System.IO.IOException("No first blob, is the source zero length?");
		}
		if (!(blob is FirstBlob)) {
			throw new System.IO.IOException("First blob is not KeyBox 'First Blob'.");
		}
		FirstBlob firstBlob = (FirstBlob)blob;
		ArrayList<KeyBlob> keyBoxEntries = new ArrayList<KeyBlob>();
		for (Blob materialBlob = Blob.GetInstance(buffer, keyFingerPrintCalculator, blobVerifier); materialBlob != null; materialBlob = Blob.GetInstance(buffer, keyFingerPrintCalculator, blobVerifier)) {
			if (materialBlob.GetType() == BlobType.FirstBlob) {
				throw new System.IO.IOException("Unexpected second 'FirstBlob', there should only be one FirstBlob at the start of the file.");
			}
			keyBoxEntries.Add((KeyBlob)materialBlob);
		}
		this.firstBlob = firstBlob;
		this.keyBlobs = Collections.UnmodifiableList(keyBoxEntries);
	}

	public virtual FirstBlob FirstBlob {
		get {
			return firstBlob;
		}
	}

	public virtual List<KeyBlob> KeyBlobs {
		get {
			return keyBlobs;
		}
	}
}
