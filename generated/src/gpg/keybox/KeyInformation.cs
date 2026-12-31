namespace Org.BouncyCastle.Gpg.Keybox;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class KeyInformation {
	private readonly byte[] fingerprint;

	private readonly long offsetToKeyID;

	private readonly int keyFlags;

	private readonly byte[] filler;

	private readonly byte[] keyID;

	internal KeyInformation(byte[] fingerprint, long offsetToKeyID, int keyFlags, byte[] filler, byte[] keyID) {
		this.fingerprint = Arrays.Clone(fingerprint);
		this.offsetToKeyID = offsetToKeyID;
		this.keyFlags = keyFlags;
		this.filler = Arrays.Clone(filler);
		this.keyID = Arrays.Clone(keyID);
	}

	internal static KeyInformation GetInstance(object src, int expectedSize, int @base) {
		if (src is KeyInformation) {
			return (KeyInformation)src;
		}
		KeyBoxByteBuffer buffer = KeyBoxByteBuffer.Wrap(src);
		int start = buffer.Position();
		byte[] fingerPrint = buffer.BN(20);
		// The keys fingerprint
		long offsetToKeyID = buffer.U32();
		// offset to the n-th key's keyID (a keyID is always 8 byte)
		// or 0 if not known which is the case only for X509.
		byte[] keyID = null;
		if (offsetToKeyID > 0) {
			keyID = buffer.RangeOf((int)(@base + offsetToKeyID), (int)(@base + offsetToKeyID + 8));
		}
		int keyFlags = buffer.U16();
		// key flags,  bit 0 = qualified signature (not yet implemented}
		buffer.U16();
		// RFU = Reserved for Future Use
		byte[] filler = buffer.BN(expectedSize - (buffer.Position() - start));
		return new KeyInformation(fingerPrint, offsetToKeyID, keyFlags, filler, keyID);
	}

	public virtual byte[] Fingerprint {
		get {
			return Arrays.Clone(fingerprint);
		}
	}

	public virtual int KeyFlags {
		get {
			return keyFlags;
		}
	}

	public virtual byte[] Filler {
		get {
			return Arrays.Clone(filler);
		}
	}

	public virtual byte[] KeyID {
		get {
			return Arrays.Clone(keyID);
		}
	}
}
