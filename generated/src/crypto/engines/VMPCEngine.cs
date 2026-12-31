namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IStreamCipher = Org.BouncyCastle.Crypto.IStreamCipher;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

public partial class VmpcEngine : IStreamCipher {
	/*
	 * variables to hold the state of the VMPC engine during encryption and
	 * decryption
	 */
	protected byte n = 0;

	protected byte[] P = null;

	protected byte s = 0;

	protected byte[] workingIV;

	protected byte[] workingKey;

	public virtual string AlgorithmName {
		get {
			return "VMPC";
		}
	}

	/// <summary>initialise a VMPC cipher.</summary>
	/// <param name="forEncryption">whether or not we are for encryption.</param>
	/// <param name="params">the parameters required to set up the cipher.</param>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the params argument is inappropriate.</remarks>
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		if (!(@params is ParametersWithIV)) {
			throw new System.ArgumentException("VMPC init parameters must include an IV");
		}
		ParametersWithIV ivParams = (ParametersWithIV)@params;
		if (!(ivParams.Parameters is KeyParameter)) {
			throw new System.ArgumentException("VMPC init parameters must include a key");
		}
		KeyParameter key = (KeyParameter)ivParams.Parameters;
		this.workingIV = ivParams.IV;
		if (workingIV == null || workingIV.Length < 1 || workingIV.Length > 768) {
			throw new System.ArgumentException("VMPC requires 1 to 768 bytes of IV");
		}
		this.workingKey = key.Key;
		InitKey(this.workingKey, this.workingIV);
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(AlgorithmName, (workingKey.Length >= 32) ? 256 : workingKey.Length * 8, @params, Utils.GetPurpose(forEncryption)));
	}

	protected virtual void InitKey(byte[] keyBytes, byte[] ivBytes) {
		s = 0;
		P = new byte[256];
		for (int i = 0; i < 256; i++) {
			P[i] = (byte)i;
		}
		for (int m = 0; m < 768; m++) {
			s = P[((sbyte)s + (sbyte)P[m & 0xff] + (sbyte)keyBytes[m % keyBytes.Length]) & 0xff];
			byte temp = P[m & 0xff];
			P[m & 0xff] = P[s & 0xff];
			P[s & 0xff] = temp;
		}
		for (int m = 0; m < 768; m++) {
			s = P[((sbyte)s + (sbyte)P[m & 0xff] + (sbyte)ivBytes[m % ivBytes.Length]) & 0xff];
			byte temp = P[m & 0xff];
			P[m & 0xff] = P[s & 0xff];
			P[s & 0xff] = temp;
		}
		n = 0;
	}

	public virtual void ProcessBytes(byte[] @in, int inOff, int len, byte[] @out, int outOff) {
		if ((inOff + len) > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		if ((outOff + len) > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		// output overlapping the input from ahead of it would overwrite input not yet read, so the input is first moved to where the output goes
		if (@in == @out && inOff < outOff && outOff - inOff < len) {
			JavaSystem.Arraycopy(@in, inOff, @out, outOff, len);
			inOff = outOff;
		}
		for (int i = 0; i < len; i++) {
			s = P[((sbyte)s + (sbyte)P[n & 0xff]) & 0xff];
			byte z = P[((sbyte)P[(P[s & 0xff]) & 0xff] + 1) & 0xff];
			// encryption
			byte temp = P[n & 0xff];
			P[n & 0xff] = P[s & 0xff];
			P[s & 0xff] = temp;
			n = (byte)(((sbyte)n + 1) & 0xff);
			// xor
			@out[i + outOff] = (byte)((sbyte)@in[i + inOff] ^ (sbyte)z);
		}
	}

	public virtual void Reset() {
		InitKey(this.workingKey, this.workingIV);
	}

	public virtual byte ReturnByte(byte @in) {
		s = P[((sbyte)s + (sbyte)P[n & 0xff]) & 0xff];
		byte z = P[((sbyte)P[(P[s & 0xff]) & 0xff] + 1) & 0xff];
		// encryption
		byte temp = P[n & 0xff];
		P[n & 0xff] = P[s & 0xff];
		P[s & 0xff] = temp;
		n = (byte)(((sbyte)n + 1) & 0xff);
		// xor
		return (byte)((sbyte)@in ^ (sbyte)z);
	}
}
