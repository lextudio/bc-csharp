namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

public partial class KeyParameter : ICipherParameters {
	private byte[] key;

	public KeyParameter(byte[] key) : this(key, 0, key.Length) {
	}

	public KeyParameter(byte[] key, int keyOff, int keyLen) : this(keyLen) {
		JavaSystem.Arraycopy(key, keyOff, this.key, 0, keyLen);
	}

	private KeyParameter(int length) {
		this.key = new byte[length];
	}

	public virtual void CopyTo(byte[] buf, int off, int len) {
		if (key.Length != len) {
			throw new System.ArgumentException("len");
		}
		JavaSystem.Arraycopy(key, 0, buf, off, len);
	}

	public virtual byte[] Key {
		get {
			return key;
		}
	}

	public virtual int KeyLength {
		get {
			return key.Length;
		}
	}

	public virtual KeyParameter Reverse() {
		KeyParameter reversed = new KeyParameter(key.Length);
		Arrays.Reverse(this.key, reversed.key);
		return reversed;
	}
}
