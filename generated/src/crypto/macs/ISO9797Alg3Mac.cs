namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using CbcBlockCipher = Org.BouncyCastle.Crypto.Modes.CbcBlockCipher;
using DesEngine = Org.BouncyCastle.Crypto.Engines.DesEngine;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using IBlockCipherPadding = Org.BouncyCastle.Crypto.Paddings.IBlockCipherPadding;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

/// <summary>
/// DES based CBC Block Cipher MAC according to ISO9797, algorithm 3 (ANSI X9.19 Retail MAC)
///
/// This could as well be derived from CBCBlockCipherMac, but then the property mac in the base
/// class must be changed to protected
/// </summary>
public partial class ISO9797Alg3Mac : IMac {
	private byte[] mac;

	private byte[] buf;

	private int bufOff;

	private IBlockCipher cipher;

	private IBlockCipherPadding padding;

	private int macSize;

	private KeyParameter lastKey2;

	private KeyParameter lastKey3;

	/// <summary>
	/// create a Retail-MAC based on a CBC block cipher. This will produce an
	/// authentication code of the length of the block size of the cipher.
	/// </summary>
	/// <param name="cipher">
	/// the cipher to be used as the basis of the MAC generation. This must
	/// be DESEngine.
	/// </param>
	public ISO9797Alg3Mac(IBlockCipher cipher) : this(cipher, cipher.GetBlockSize() * 8, null) {
	}

	/// <summary>
	/// create a Retail-MAC based on a CBC block cipher. This will produce an
	/// authentication code of the length of the block size of the cipher.
	/// </summary>
	/// <param name="cipher">the cipher to be used as the basis of the MAC generation.</param>
	/// <param name="padding">the padding to be used to complete the last block.</param>
	public ISO9797Alg3Mac(IBlockCipher cipher, IBlockCipherPadding padding) : this(cipher, cipher.GetBlockSize() * 8, padding) {
	}

	/// <summary>
	/// create a Retail-MAC based on a block cipher with the size of the
	/// MAC been given in bits. This class uses single DES CBC mode as the basis for the
	/// MAC generation.
	/// </summary>
	/// <param name="cipher">the cipher to be used as the basis of the MAC generation.</param>
	/// <param name="macSizeInBits">the size of the MAC in bits, must be a multiple of 8.</param>
	/// <remarks>
	/// Note: the size of the MAC must be at least 24 bits (FIPS Publication 81),
	/// or 16 bits if being used as a data authenticator (FIPS Publication 113),
	/// and in general should be less than the size of the block cipher as it reduces
	/// the chance of an exhaustive attack (see Handbook of Applied Cryptography).
	/// </remarks>
	public ISO9797Alg3Mac(IBlockCipher cipher, int macSizeInBits) : this(cipher, macSizeInBits, null) {
	}

	/// <summary>
	/// create a standard MAC based on a block cipher with the size of the
	/// MAC been given in bits. This class uses single DES CBC mode as the basis for the
	/// MAC generation. The final block is decrypted and then encrypted using the
	/// middle and right part of the key.
	/// </summary>
	/// <param name="cipher">the cipher to be used as the basis of the MAC generation.</param>
	/// <param name="macSizeInBits">the size of the MAC in bits, must be a multiple of 8.</param>
	/// <param name="padding">the padding to be used to complete the last block.</param>
	/// <remarks>
	/// Note: the size of the MAC must be at least 24 bits (FIPS Publication 81),
	/// or 16 bits if being used as a data authenticator (FIPS Publication 113),
	/// and in general should be less than the size of the block cipher as it reduces
	/// the chance of an exhaustive attack (see Handbook of Applied Cryptography).
	/// </remarks>
	public ISO9797Alg3Mac(IBlockCipher cipher, int macSizeInBits, IBlockCipherPadding padding) {
		if ((macSizeInBits % 8) != 0) {
			throw new System.ArgumentException("MAC size must be multiple of 8");
		}
		if (!(cipher is DesEngine)) {
			throw new System.ArgumentException("cipher must be instance of DESEngine");
		}
		this.cipher = CbcBlockCipher.NewInstance(cipher);
		this.padding = padding;
		this.macSize = macSizeInBits / 8;
		mac = new byte[cipher.GetBlockSize()];
		buf = new byte[cipher.GetBlockSize()];
		bufOff = 0;
	}

	public virtual string AlgorithmName {
		get {
			return "ISO9797Alg3";
		}
	}

	public virtual void Init(ICipherParameters @params) {
		Reset();
		if (!(@params is KeyParameter || @params is ParametersWithIV)) {
			throw new System.ArgumentException("params must be an instance of KeyParameter or ParametersWithIV");
		}
		// KeyParameter must contain a double or triple length DES key,
		// however the underlying cipher is a single DES. The middle and
		// right key are used only in the final step.
		KeyParameter kp;
		if (@params is KeyParameter) {
			kp = (KeyParameter)@params;
		}
		else {
			kp = (KeyParameter)((ParametersWithIV)@params).Parameters;
		}
		KeyParameter key1;
		byte[] keyvalue = kp.Key;
		if (keyvalue.Length == 16) {
			// Double length DES key
			key1 = new KeyParameter(keyvalue, 0, 8);
			this.lastKey2 = new KeyParameter(keyvalue, 8, 8);
			this.lastKey3 = key1;
		}
		else if (keyvalue.Length == 24) {
			// Triple length DES key
			key1 = new KeyParameter(keyvalue, 0, 8);
			this.lastKey2 = new KeyParameter(keyvalue, 8, 8);
			this.lastKey3 = new KeyParameter(keyvalue, 16, 8);
		}
		else {
			throw new System.ArgumentException("Key must be either 112 or 168 bit long");
		}
		if (@params is ParametersWithIV) {
			cipher.Init(true, new ParametersWithIV(key1, ((ParametersWithIV)@params).IV));
		}
		else {
			cipher.Init(true, key1);
		}
	}

	public virtual int GetMacSize() {
		return macSize;
	}

	public virtual void Update(byte @in) {
		if (bufOff == buf.Length) {
			cipher.ProcessBlock(buf, 0, mac, 0);
			bufOff = 0;
		}
		buf[bufOff++] = @in;
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		if (len < 0) {
			throw new System.ArgumentException("Can't have a negative input length!");
		}
		int blockSize = cipher.GetBlockSize();
		int resultLen = 0;
		int gapLen = blockSize - bufOff;
		if (len > gapLen) {
			JavaSystem.Arraycopy(@in, inOff, buf, bufOff, gapLen);
			resultLen += cipher.ProcessBlock(buf, 0, mac, 0);
			bufOff = 0;
			len -= gapLen;
			inOff += gapLen;
			while (len > blockSize) {
				resultLen += cipher.ProcessBlock(@in, inOff, mac, 0);
				len -= blockSize;
				inOff += blockSize;
			}
		}
		JavaSystem.Arraycopy(@in, inOff, buf, bufOff, len);
		bufOff += len;
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		int blockSize = cipher.GetBlockSize();
		if (padding == null) {
			//
			// pad with zeroes
			//
			while (bufOff < blockSize) {
				buf[bufOff] = 0;
				bufOff++;
			}
		}
		else {
			if (bufOff == blockSize) {
				cipher.ProcessBlock(buf, 0, mac, 0);
				bufOff = 0;
			}
			padding.AddPadding(buf, bufOff);
		}
		cipher.ProcessBlock(buf, 0, mac, 0);
		// Added to code from base class
		DesEngine deseng = new DesEngine();
		deseng.Init(false, this.lastKey2);
		deseng.ProcessBlock(mac, 0, mac, 0);
		deseng.Init(true, this.lastKey3);
		deseng.ProcessBlock(mac, 0, mac, 0);
		// ****
		JavaSystem.Arraycopy(mac, 0, @out, outOff, macSize);
		Reset();
		return macSize;
	}

	/// <summary>Reset the mac generator.</summary>
	public virtual void Reset() {
		/*
		 * clean the buffer.
		 */
		for (int i = 0; i < buf.Length; i++) {
			buf[i] = 0;
		}
		bufOff = 0;
		/*
		 * reset the underlying cipher.
		 */
		cipher.Reset();
	}
}
