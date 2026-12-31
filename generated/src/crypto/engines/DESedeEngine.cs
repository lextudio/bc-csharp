namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BitsOfSecurityConstraint = Org.BouncyCastle.Crypto.Constraints.BitsOfSecurityConstraint;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;

/// <summary>a class that provides a basic DESede (or Triple DES) engine.</summary>
/// <remarks>
/// Note: two-key Triple DES (a 16 byte key) provides 112 bits of security at most and is
/// disallowed under SP 800-131A after 2030, and NIST IR 8547, Table 6, lists three-key TDEA as
/// deprecated. A <see cref="BitsOfSecurityConstraint"/> of 128
/// refuses both.
/// </remarks>
public partial class DesEdeEngine : DesBase, IBlockCipher {
	protected const int BLOCK_SIZE = 8;

	private int[] workingKey1 = null;

	private int[] workingKey2 = null;

	private int[] workingKey3 = null;

	private bool forEncryption;

	/// <summary>standard constructor.</summary>
	public DesEdeEngine() {
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(AlgorithmName, BitsOfSecurity()));
	}

	/// <summary>initialise a DESede cipher.</summary>
	/// <param name="encrypting">whether or not we are for encryption.</param>
	/// <param name="params">the parameters required to set up the cipher.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the params argument is
	///                                  inappropriate.
	/// </remarks>
	public virtual void Init(bool encrypting, ICipherParameters @params) {
		if (!(@params is KeyParameter)) {
			throw new System.ArgumentException("invalid parameter passed to DESede init - " + @params.GetType().GetName());
		}
		byte[] keyMaster = ((KeyParameter)@params).Key;
		if (keyMaster.Length != 24 && keyMaster.Length != 16) {
			throw new System.ArgumentException("key size must be 16 or 24 bytes.");
		}
		this.forEncryption = encrypting;
		byte[] key1 = new byte[8];
		JavaSystem.Arraycopy(keyMaster, 0, key1, 0, key1.Length);
		int[] newWorkingKey1 = GenerateWorkingKey(encrypting, key1);
		Arrays.Clear(key1);
		byte[] key2 = new byte[8];
		JavaSystem.Arraycopy(keyMaster, 8, key2, 0, key2.Length);
		int[] newWorkingKey2 = GenerateWorkingKey(!encrypting, key2);
		Arrays.Clear(key2);
		int[] newWorkingKey3;
		if (keyMaster.Length == 24) {
			byte[] key3 = new byte[8];
			JavaSystem.Arraycopy(keyMaster, 16, key3, 0, key3.Length);
			newWorkingKey3 = GenerateWorkingKey(encrypting, key3);
			Arrays.Clear(key3);
		}
		else {
			newWorkingKey3 = newWorkingKey1;
		}
		// clear the previous key schedules when re-keyed, rather than leaving them for the collector
		Arrays.Clear(workingKey1);
		Arrays.Clear(workingKey2);
		Arrays.Clear(workingKey3);
		workingKey1 = newWorkingKey1;
		workingKey2 = newWorkingKey2;
		workingKey3 = newWorkingKey3;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(AlgorithmName, BitsOfSecurity(), @params, Utils.GetPurpose(forEncryption)));
	}

	public virtual string AlgorithmName {
		get {
			return "DESede";
		}
	}

	public virtual int GetBlockSize() {
		return BLOCK_SIZE;
	}

	public virtual int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if (workingKey1 == null) {
			throw new System.InvalidOperationException("DESede engine not initialised");
		}
		if ((inOff + BLOCK_SIZE) > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		if ((outOff + BLOCK_SIZE) > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		byte[] temp = new byte[BLOCK_SIZE];
		if (forEncryption) {
			DesFunc(workingKey1, @in, inOff, temp, 0);
			DesFunc(workingKey2, temp, 0, temp, 0);
			DesFunc(workingKey3, temp, 0, @out, outOff);
		}
		else {
			DesFunc(workingKey3, @in, inOff, temp, 0);
			DesFunc(workingKey2, temp, 0, temp, 0);
			DesFunc(workingKey1, temp, 0, @out, outOff);
		}
		return BLOCK_SIZE;
	}

	public virtual void Reset() {
	}

	// Service Definitions
	private int BitsOfSecurity() {
		if (workingKey1 != null && workingKey1 == workingKey3) {
			return 80;
		}
		return 112;
	}
}
