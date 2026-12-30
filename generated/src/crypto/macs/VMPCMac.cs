namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;

public partial class VmpcMac : IMac {
	private byte g;

	private byte n = 0;

	private byte[] P = null;

	private byte s = 0;

	private byte[] T;

	private byte[] workingIV;

	private byte[] workingKey;

	private byte x1;

	private byte x2;

	private byte x3;

	private byte x4;

	public virtual int DoFinal(byte[] @out, int outOff) {
		// Execute the Post-Processing Phase
		for (int r = 1; r < 25; r++) {
			s = P[((sbyte)s + (sbyte)P[n & 0xff]) & 0xff];
			x4 = P[((sbyte)x4 + (sbyte)x3 + r) & 0xff];
			x3 = P[((sbyte)x3 + (sbyte)x2 + r) & 0xff];
			x2 = P[((sbyte)x2 + (sbyte)x1 + r) & 0xff];
			x1 = P[((sbyte)x1 + (sbyte)s + r) & 0xff];
			T[g & 0x1f] = (byte)((sbyte)T[g & 0x1f] ^ (sbyte)x1);
			T[((sbyte)g + 1) & 0x1f] = (byte)((sbyte)T[((sbyte)g + 1) & 0x1f] ^ (sbyte)x2);
			T[((sbyte)g + 2) & 0x1f] = (byte)((sbyte)T[((sbyte)g + 2) & 0x1f] ^ (sbyte)x3);
			T[((sbyte)g + 3) & 0x1f] = (byte)((sbyte)T[((sbyte)g + 3) & 0x1f] ^ (sbyte)x4);
			g = (byte)(((sbyte)g + 4) & 0x1f);
			byte temp = P[n & 0xff];
			P[n & 0xff] = P[s & 0xff];
			P[s & 0xff] = temp;
			n = (byte)(((sbyte)n + 1) & 0xff);
		}
		// Input T to the IV-phase of the VMPC KSA
		for (int m = 0; m < 768; m++) {
			s = P[((sbyte)s + (sbyte)P[m & 0xff] + (sbyte)T[m & 0x1f]) & 0xff];
			byte temp = P[m & 0xff];
			P[m & 0xff] = P[s & 0xff];
			P[s & 0xff] = temp;
		}
		// Store 20 new outputs of the VMPC Stream Cipher in table M
		byte[] M = new byte[20];
		for (int i = 0; i < 20; i++) {
			s = P[((sbyte)s + (sbyte)P[i & 0xff]) & 0xff];
			M[i] = P[((sbyte)P[(P[s & 0xff]) & 0xff] + 1) & 0xff];
			byte temp = P[i & 0xff];
			P[i & 0xff] = P[s & 0xff];
			P[s & 0xff] = temp;
		}
		JavaSystem.Arraycopy(M, 0, @out, outOff, M.Length);
		Reset();
		return M.Length;
	}

	public virtual string AlgorithmName {
		get {
			return "VMPC-MAC";
		}
	}

	public virtual int GetMacSize() {
		return 20;
	}

	public virtual void Init(ICipherParameters @params) {
		if (!(@params is ParametersWithIV)) {
			throw new System.ArgumentException("VMPC-MAC Init parameters must include an IV");
		}
		ParametersWithIV ivParams = (ParametersWithIV)@params;
		KeyParameter key = (KeyParameter)ivParams.Parameters;
		if (!(ivParams.Parameters is KeyParameter)) {
			throw new System.ArgumentException("VMPC-MAC Init parameters must include a key");
		}
		this.workingIV = ivParams.GetIV();
		if (workingIV == null || workingIV.Length < 1 || workingIV.Length > 768) {
			throw new System.ArgumentException("VMPC-MAC requires 1 to 768 bytes of IV");
		}
		this.workingKey = key.GetKey();
		Reset();
	}

	private void InitKey(byte[] keyBytes, byte[] ivBytes) {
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

	public virtual void Reset() {
		InitKey(this.workingKey, this.workingIV);
		g = x1 = x2 = x3 = x4 = n = 0;
		T = new byte[32];
		for (int i = 0; i < 32; i++) {
			T[i] = 0;
		}
	}

	public virtual void Update(byte @in) {
		s = P[((sbyte)s + (sbyte)P[n & 0xff]) & 0xff];
		byte c = (byte)((sbyte)@in ^ (sbyte)P[((sbyte)P[(P[s & 0xff]) & 0xff] + 1) & 0xff]);
		x4 = P[((sbyte)x4 + (sbyte)x3) & 0xff];
		x3 = P[((sbyte)x3 + (sbyte)x2) & 0xff];
		x2 = P[((sbyte)x2 + (sbyte)x1) & 0xff];
		x1 = P[((sbyte)x1 + (sbyte)s + (sbyte)c) & 0xff];
		T[g & 0x1f] = (byte)((sbyte)T[g & 0x1f] ^ (sbyte)x1);
		T[((sbyte)g + 1) & 0x1f] = (byte)((sbyte)T[((sbyte)g + 1) & 0x1f] ^ (sbyte)x2);
		T[((sbyte)g + 2) & 0x1f] = (byte)((sbyte)T[((sbyte)g + 2) & 0x1f] ^ (sbyte)x3);
		T[((sbyte)g + 3) & 0x1f] = (byte)((sbyte)T[((sbyte)g + 3) & 0x1f] ^ (sbyte)x4);
		g = (byte)(((sbyte)g + 4) & 0x1f);
		byte temp = P[n & 0xff];
		P[n & 0xff] = P[s & 0xff];
		P[s & 0xff] = temp;
		n = (byte)(((sbyte)n + 1) & 0xff);
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		if ((inOff + len) > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		for (int i = 0; i < len; i++) {
			Update(@in[inOff + i]);
		}
	}
}
