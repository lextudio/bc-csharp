namespace Org.BouncyCastle.Crypto.Prng;

using Org.BouncyCastle.Sharpen;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>A secure random that returns pre-seeded data to calls of nextBytes() or generateSeed().</summary>
public partial class FixedSecureRandom : SecureRandom {
	private byte[] _data;

	private int _index;

	private int _intPad;

	public FixedSecureRandom(byte[] value) : this(false, new byte[][] { value }) {
	}

	public FixedSecureRandom(byte[][] values) : this(false, values) {
	}

	/// <summary>
	/// Pad the data on integer boundaries. This is necessary for the classpath project's BigInteger
	/// implementation.
	/// </summary>
	public FixedSecureRandom(bool intPad, byte[] value) : this(intPad, new byte[][] { value }) {
	}

	/// <summary>
	/// Pad the data on integer boundaries. This is necessary for the classpath project's BigInteger
	/// implementation.
	/// </summary>
	public FixedSecureRandom(bool intPad, byte[][] values) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		for (int i = 0; i != values.Length; i++) {
			try {
				bOut.Write(values[i]);
			}
			catch (System.IO.IOException e) {
				throw new System.ArgumentException("can't save value array.");
			}
		}
		_data = bOut.ToByteArray();
		if (intPad) {
			_intPad = _data.Length % 4;
		}
	}

	public override void NextBytes(byte[] bytes) {
		JavaSystem.Arraycopy(_data, _index, bytes, 0, bytes.Length);
		_index += bytes.Length;
	}

	public override byte[] GenerateSeed(int numBytes) {
		byte[] bytes = new byte[numBytes];
		this.NextBytes(bytes);
		return bytes;
	}

	//
	// classpath's implementation of SecureRandom doesn't currently go back to nextBytes
	// when next is called. We can't override next as it's a final method.
	//
	public override int NextInt() {
		int val = 0;
		val |= NextValue() << 24;
		val |= NextValue() << 16;
		if (_intPad == 2) {
			_intPad--;
		}
		else {
			val |= NextValue() << 8;
		}
		if (_intPad == 1) {
			_intPad--;
		}
		else {
			val |= NextValue();
		}
		return val;
	}

	//
	// classpath's implementation of SecureRandom doesn't currently go back to nextBytes
	// when next is called. We can't override next as it's a final method.
	//
	public override long NextLong() {
		long val = 0;
		val |= (long)NextValue() << 56;
		val |= (long)NextValue() << 48;
		val |= (long)NextValue() << 40;
		val |= (long)NextValue() << 32;
		val |= (long)NextValue() << 24;
		val |= (long)NextValue() << 16;
		val |= (long)NextValue() << 8;
		val |= (long)NextValue();
		return val;
	}

	public virtual bool IsExhausted {
		get {
			return _index == _data.Length;
		}
	}

	private int NextValue() {
		return _data[_index++] & 0xff;
	}
}
