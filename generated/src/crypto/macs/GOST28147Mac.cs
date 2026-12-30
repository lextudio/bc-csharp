namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using ParametersWithSBox = Org.BouncyCastle.Crypto.Parameters.ParametersWithSBox;

/*
 * implementation of GOST 28147-89 MAC
 */
public partial class Gost28147Mac : IMac {
	private readonly CryptoServicePurpose purpose;

	private const int BLOCK_SIZE = 8;

	private const int MAC_SIZE = 4;

	private int bufOff;

	private byte[] buf;

	private byte[] mac;

	private bool firstStep = true;

	private int[] workingKey = null;

	private byte[] macIV = null;

	//
	// This is default S-box - E_A.
	private byte[] S = new byte[] { 0x9, 0x6, 0x3, 0x2, 0x8, 0xB, 0x1, 0x7, 0xA, 0x4, 0xE, 0xF, 0xC, 0x0, 0xD, 0x5, 0x3, 0x7, 0xE, 0x9, 0x8, 0xA, 0xF, 0x0, 0x5, 0x2, 0x6, 0xC, 0xB, 0x4, 0xD, 0x1, 0xE, 0x4, 0x6, 0x2, 0xB, 0x3, 0xD, 0x8, 0xC, 0xF, 0x5, 0xA, 0x0, 0x7, 0x1, 0x9, 0xE, 0x7, 0xA, 0xC, 0xD, 0x1, 0x3, 0x9, 0x0, 0x2, 0xB, 0x4, 0xF, 0x8, 0x5, 0x6, 0xB, 0x5, 0x1, 0x9, 0x8, 0xD, 0xF, 0x0, 0xE, 0x4, 0x2, 0x3, 0xC, 0x7, 0xA, 0x6, 0x3, 0xA, 0xD, 0xC, 0x1, 0x2, 0x0, 0xB, 0x7, 0x5, 0x9, 0x4, 0x8, 0xF, 0xE, 0x6, 0x1, 0xD, 0x2, 0x9, 0x7, 0xA, 0x6, 0x0, 0x8, 0xC, 0x4, 0x5, 0xF, 0x3, 0xB, 0xE, 0xB, 0xA, 0xF, 0x5, 0x0, 0xC, 0xE, 0x8, 0x6, 0x2, 0x3, 0x9, 0x1, 0x7, 0xD, 0x4 };

	public Gost28147Mac() : this(CryptoServicePurpose.AUTHENTICATION) {
	}

	public Gost28147Mac(CryptoServicePurpose purpose) {
		this.purpose = purpose;
		mac = new byte[BLOCK_SIZE];
		buf = new byte[BLOCK_SIZE];
		bufOff = 0;
	}

	private int[] GenerateWorkingKey(byte[] userKey) {
		if (userKey.Length != 32) {
			throw new System.ArgumentException("Key length invalid. Key needs to be 32 byte - 256 bit!!!");
		}
		int[] key = new int[8];
		for (int i = 0; i != 8; i++) {
			key[i] = Pack.LittleEndianToInt(userKey, i * 4);
		}
		return key;
	}

	public virtual void Init(ICipherParameters @params) {
		Reset();
		buf = new byte[BLOCK_SIZE];
		macIV = null;
		RecursiveInit(@params);
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(AlgorithmName, 178, @params, purpose));
	}

	private void RecursiveInit(ICipherParameters @params) {
		if (@params == null) {
			return;
		}
		ICipherParameters child = null;
		if (@params is ParametersWithSBox) {
			ParametersWithSBox param = (ParametersWithSBox)@params;
			//
			// Set the S-Box
			//
			JavaSystem.Arraycopy(param.GetSBox(), 0, this.S, 0, param.GetSBox().Length);
			child = param.Parameters;
		}
		else if (@params is KeyParameter) {
			workingKey = GenerateWorkingKey(((KeyParameter)@params).GetKey());
		}
		else if (@params is ParametersWithIV) {
			ParametersWithIV p = (ParametersWithIV)@params;
			JavaSystem.Arraycopy(p.GetIV(), 0, mac, 0, mac.Length);
			macIV = p.GetIV();
			// don't skip the initial CM5Func
			child = p.Parameters;
		}
		else {
			throw new System.ArgumentException("invalid parameter passed to GOST28147 init - " + @params.GetType().GetName());
		}
		RecursiveInit(child);
	}

	public virtual string AlgorithmName {
		get {
			return "GOST28147Mac";
		}
	}

	public virtual int GetMacSize() {
		return MAC_SIZE;
	}

	private int Gost28147_mainStep(int n1, int key) {
		int cm = (key + n1);
		// CM1
		// S-box replacing
		int om = (sbyte)S[0 + ((cm >> (0 * 4)) & 0xF)] << (0 * 4);
		om += (sbyte)S[16 + ((cm >> (1 * 4)) & 0xF)] << (1 * 4);
		om += (sbyte)S[32 + ((cm >> (2 * 4)) & 0xF)] << (2 * 4);
		om += (sbyte)S[48 + ((cm >> (3 * 4)) & 0xF)] << (3 * 4);
		om += (sbyte)S[64 + ((cm >> (4 * 4)) & 0xF)] << (4 * 4);
		om += (sbyte)S[80 + ((cm >> (5 * 4)) & 0xF)] << (5 * 4);
		om += (sbyte)S[96 + ((cm >> (6 * 4)) & 0xF)] << (6 * 4);
		om += (sbyte)S[112 + ((cm >> (7 * 4)) & 0xF)] << (7 * 4);
		return om << 11 | om >>> (32 - 11);
		// 11-leftshift
	}

	private void Gost28147MacFunc(int[] workingKey, byte[] @in, int inOff, byte[] @out, int outOff) {
		int N1 = Pack.LittleEndianToInt(@in, inOff);
		int N2 = Pack.LittleEndianToInt(@in, inOff + 4);
		int tmp;
		//tmp -> for saving N1
		for (int k = 0; k < 2; k++) {
			for (int j = 0; j < 8; j++) {
				tmp = N1;
				N1 = N2 ^ Gost28147_mainStep(N1, workingKey[j]);
				// CM2
				N2 = tmp;
			}
		}
		Pack.IntToLittleEndian(N1, @out, outOff);
		Pack.IntToLittleEndian(N2, @out, outOff + 4);
	}

	public virtual void Update(byte @in) {
		if (bufOff == buf.Length) {
			byte[] sum = new byte[buf.Length];
			if (firstStep) {
				firstStep = false;
				if (macIV != null) {
					CM5func(buf, 0, macIV, sum);
				}
				else {
					JavaSystem.Arraycopy(buf, 0, sum, 0, mac.Length);
				}
			}
			else {
				CM5func(buf, 0, mac, sum);
			}
			Gost28147MacFunc(workingKey, sum, 0, mac, 0);
			bufOff = 0;
		}
		buf[bufOff++] = @in;
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		if (len < 0) {
			throw new System.ArgumentException("Can't have a negative input length!");
		}
		int gapLen = BLOCK_SIZE - bufOff;
		if (len > gapLen) {
			JavaSystem.Arraycopy(@in, inOff, buf, bufOff, gapLen);
			byte[] sum = new byte[buf.Length];
			if (firstStep) {
				firstStep = false;
				if (macIV != null) {
					CM5func(buf, 0, macIV, sum);
				}
				else {
					JavaSystem.Arraycopy(buf, 0, sum, 0, mac.Length);
				}
			}
			else {
				CM5func(buf, 0, mac, sum);
			}
			Gost28147MacFunc(workingKey, sum, 0, mac, 0);
			bufOff = 0;
			len -= gapLen;
			inOff += gapLen;
			while (len > BLOCK_SIZE) {
				CM5func(@in, inOff, mac, sum);
				Gost28147MacFunc(workingKey, sum, 0, mac, 0);
				len -= BLOCK_SIZE;
				inOff += BLOCK_SIZE;
			}
		}
		JavaSystem.Arraycopy(@in, inOff, buf, bufOff, len);
		bufOff += len;
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		//padding with zero
		while (bufOff < BLOCK_SIZE) {
			buf[bufOff] = 0;
			bufOff++;
		}
		byte[] sum = new byte[buf.Length];
		if (firstStep) {
			firstStep = false;
			JavaSystem.Arraycopy(buf, 0, sum, 0, mac.Length);
		}
		else {
			CM5func(buf, 0, mac, sum);
		}
		Gost28147MacFunc(workingKey, sum, 0, mac, 0);
		JavaSystem.Arraycopy(mac, (mac.Length / 2) - MAC_SIZE, @out, outOff, MAC_SIZE);
		Reset();
		return MAC_SIZE;
	}

	public virtual void Reset() {
		/*
		 * clean the buffer.
		 */
		for (int i = 0; i < buf.Length; i++) {
			buf[i] = 0;
		}
		bufOff = 0;
		firstStep = true;
	}

	private static void CM5func(byte[] buf, int bufOff, byte[] mac, byte[] sum) {
		for (int i = 0; i < BLOCK_SIZE; ++i) {
			sum[i] = (byte)((sbyte)buf[bufOff + i] ^ (sbyte)mac[i]);
		}
	}
}
