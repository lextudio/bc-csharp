namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IWrapper = Org.BouncyCastle.Crypto.IWrapper;
using InvalidCipherTextException = Org.BouncyCastle.Crypto.InvalidCipherTextException;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;

/// <summary>
/// an implementation of the AES Key Wrapper from the NIST Key Wrap
/// Specification as described in RFC 3394.
/// </summary>
/// <remarks>
/// For further details see: <see href="https://www.ietf.org/rfc/rfc3394.txt">https://www.ietf.org/rfc/rfc3394.txt</see>
/// and  <see href="https://csrc.nist.gov/encryption/kms/key-wrap.pdf">https://csrc.nist.gov/encryption/kms/key-wrap.pdf</see>.
/// </remarks>
public partial class Rfc3394WrapEngine : IWrapper {
	private static readonly byte[] DEFAULT_IV = new byte[] { unchecked((byte)(0xa6)), unchecked((byte)(0xa6)), unchecked((byte)(0xa6)), unchecked((byte)(0xa6)), unchecked((byte)(0xa6)), unchecked((byte)(0xa6)), unchecked((byte)(0xa6)), unchecked((byte)(0xa6)) };

	private readonly IBlockCipher engine;

	private readonly bool wrapCipherMode;

	private readonly byte[] iv = new byte[8];

	private KeyParameter param = null;

	private bool forWrapping = true;

	/// <summary>Create a RFC 3394 WrapEngine specifying the encrypt for wrapping, decrypt for unwrapping.</summary>
	/// <param name="engine">the block cipher to be used for wrapping.</param>
	public Rfc3394WrapEngine(IBlockCipher engine) : this(engine, false) {
	}

	/// <summary>Create a RFC 3394 WrapEngine specifying the direction for wrapping and unwrapping..</summary>
	/// <param name="engine">the block cipher to be used for wrapping.</param>
	/// <param name="useReverseDirection">true if engine should be used in decryption mode for wrapping, false otherwise.</param>
	public Rfc3394WrapEngine(IBlockCipher engine, bool useReverseDirection) {
		this.engine = engine;
		this.wrapCipherMode = !useReverseDirection;
	}

	public virtual void Init(bool forWrapping, ICipherParameters param) {
		this.forWrapping = forWrapping;
		if (param is ParametersWithRandom) {
			param = ((ParametersWithRandom)param).Parameters;
		}
		if (param is KeyParameter) {
			this.param = (KeyParameter)param;
			JavaSystem.Arraycopy(DEFAULT_IV, 0, iv, 0, 8);
		}
		else if (param is ParametersWithIV) {
			ParametersWithIV withIV = (ParametersWithIV)param;
			byte[] iv = withIV.IV;
			if (iv.Length != 8) {
				throw new System.ArgumentException("IV not equal to 8");
			}
			this.param = (KeyParameter)withIV.Parameters;
			JavaSystem.Arraycopy(iv, 0, this.iv, 0, 8);
		}
		else {
			throw new System.ArgumentException("invalid parameter passed to " + AlgorithmName + " init - " + param.GetType().GetName());
		}
	}

	public virtual string AlgorithmName {
		get {
			return engine.AlgorithmName;
		}
	}

	public virtual byte[] Wrap(byte[] @in, int inOff, int inLen) {
		if (!forWrapping) {
			throw new System.InvalidOperationException("not set for wrapping");
		}
		if (inLen < 8) {
			throw new DataLengthException("wrap data must be at least 8 bytes");
		}
		int n = inLen / 8;
		if ((n * 8) != inLen) {
			throw new DataLengthException("wrap data must be a multiple of 8 bytes");
		}
		engine.Init(wrapCipherMode, param);
		byte[] block = new byte[inLen + iv.Length];
		JavaSystem.Arraycopy(iv, 0, block, 0, iv.Length);
		JavaSystem.Arraycopy(@in, inOff, block, iv.Length, inLen);
		if (n == 1) {
			engine.ProcessBlock(block, 0, block, 0);
		}
		else {
			byte[] buf = new byte[8 + iv.Length];
			for (int j = 0; j != 6; j++) {
				for (int i = 1; i <= n; i++) {
					JavaSystem.Arraycopy(block, 0, buf, 0, iv.Length);
					JavaSystem.Arraycopy(block, 8 * i, buf, iv.Length, 8);
					engine.ProcessBlock(buf, 0, buf, 0);
					int t = n * j + i;
					for (int k = 1; t != 0; k++) {
						byte v = (byte)t;
						buf[iv.Length - k] ^= v;
						t >>>= 8;
					}
					JavaSystem.Arraycopy(buf, 0, block, 0, 8);
					JavaSystem.Arraycopy(buf, 8, block, 8 * i, 8);
				}
			}
		}
		return block;
	}

	public virtual byte[] Unwrap(byte[] @in, int inOff, int inLen) {
		if (forWrapping) {
			throw new System.InvalidOperationException("not set for unwrapping");
		}
		if (inLen < 16) {
			throw new InvalidCipherTextException("unwrap data too short");
		}
		int n = inLen / 8;
		if ((n * 8) != inLen) {
			throw new InvalidCipherTextException("unwrap data must be a multiple of 8 bytes");
		}
		engine.Init(!wrapCipherMode, param);
		byte[] block = new byte[inLen - iv.Length];
		byte[] a = new byte[iv.Length];
		byte[] buf = new byte[8 + iv.Length];
		n = n - 1;
		if (n == 1) {
			engine.ProcessBlock(@in, inOff, buf, 0);
			JavaSystem.Arraycopy(buf, 0, a, 0, iv.Length);
			JavaSystem.Arraycopy(buf, iv.Length, block, 0, 8);
		}
		else {
			JavaSystem.Arraycopy(@in, inOff, a, 0, iv.Length);
			JavaSystem.Arraycopy(@in, inOff + iv.Length, block, 0, inLen - iv.Length);
			for (int j = 5; j >= 0; j--) {
				for (int i = n; i >= 1; i--) {
					JavaSystem.Arraycopy(a, 0, buf, 0, iv.Length);
					JavaSystem.Arraycopy(block, 8 * (i - 1), buf, iv.Length, 8);
					int t = n * j + i;
					for (int k = 1; t != 0; k++) {
						byte v = (byte)t;
						buf[iv.Length - k] ^= v;
						t >>>= 8;
					}
					engine.ProcessBlock(buf, 0, buf, 0);
					JavaSystem.Arraycopy(buf, 0, a, 0, 8);
					JavaSystem.Arraycopy(buf, 8, block, 8 * (i - 1), 8);
				}
			}
		}
		if (n != 1) {
			if (!Arrays.ConstantTimeAreEqual(a, iv)) {
				throw new InvalidCipherTextException("checksum failed");
			}
		}
		else {
			// TODO: old (incorrect) backwards compatible unwrap - will be removed.
			if (!Arrays.ConstantTimeAreEqual(a, iv)) {
				JavaSystem.Arraycopy(@in, inOff, a, 0, iv.Length);
				JavaSystem.Arraycopy(@in, inOff + iv.Length, block, 0, inLen - iv.Length);
				for (int j = 5; j >= 0; j--) {
					JavaSystem.Arraycopy(a, 0, buf, 0, iv.Length);
					JavaSystem.Arraycopy(block, 0, buf, iv.Length, 8);
					int t = n * j + 1;
					for (int k = 1; t != 0; k++) {
						byte v = (byte)t;
						buf[iv.Length - k] ^= v;
						t >>>= 8;
					}
					engine.ProcessBlock(buf, 0, buf, 0);
					JavaSystem.Arraycopy(buf, 0, a, 0, 8);
					JavaSystem.Arraycopy(buf, 8, block, 0, 8);
				}
				if (!Arrays.ConstantTimeAreEqual(a, iv)) {
					throw new InvalidCipherTextException("checksum failed");
				}
			}
		}
		return block;
	}
}
