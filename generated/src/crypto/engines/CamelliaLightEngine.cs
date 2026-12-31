namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;

/// <summary>Camellia - based on RFC 3713, smaller implementation, about half the size of CamelliaEngine.</summary>
public partial class CamelliaLightEngine : IBlockCipher {
	private const int BLOCK_SIZE = 16;

	private const int MASK8 = 0xff;

	private bool initialized = false;

	private int _keySize;

	private bool forEncryption;

	private int[] subkey = new int[24 * 4];

	private int[] kw = new int[4 * 2];

	// for whitening
	private int[] ke = new int[6 * 2];

	// for FL and FL^(-1)
	private static readonly int[] SIGMA = new int[] { unchecked((int)0xa09e667f), 0x3bcc908b, unchecked((int)0xb67ae858), 0x4caa73b2, unchecked((int)0xc6ef372f), unchecked((int)0xe94f82be), 0x54ff53a5, unchecked((int)0xf1d36f1c), 0x10e527fa, unchecked((int)0xde682d1d), unchecked((int)0xb05688c2), unchecked((int)0xb3e6c1fd) };

	/*
	 *
	 * S-box data
	 *
	 */
	private static readonly byte[] SBOX1 = new byte[] { unchecked((byte)(112)), unchecked((byte)(130)), unchecked((byte)(44)), unchecked((byte)(236)), unchecked((byte)(179)), unchecked((byte)(39)), unchecked((byte)(192)), unchecked((byte)(229)), unchecked((byte)(228)), unchecked((byte)(133)), unchecked((byte)(87)), unchecked((byte)(53)), unchecked((byte)(234)), unchecked((byte)(12)), unchecked((byte)(174)), unchecked((byte)(65)), unchecked((byte)(35)), unchecked((byte)(239)), unchecked((byte)(107)), unchecked((byte)(147)), unchecked((byte)(69)), unchecked((byte)(25)), unchecked((byte)(165)), unchecked((byte)(33)), unchecked((byte)(237)), unchecked((byte)(14)), unchecked((byte)(79)), unchecked((byte)(78)), unchecked((byte)(29)), unchecked((byte)(101)), unchecked((byte)(146)), unchecked((byte)(189)), unchecked((byte)(134)), unchecked((byte)(184)), unchecked((byte)(175)), unchecked((byte)(143)), unchecked((byte)(124)), unchecked((byte)(235)), unchecked((byte)(31)), unchecked((byte)(206)), unchecked((byte)(62)), unchecked((byte)(48)), unchecked((byte)(220)), unchecked((byte)(95)), unchecked((byte)(94)), unchecked((byte)(197)), unchecked((byte)(11)), unchecked((byte)(26)), unchecked((byte)(166)), unchecked((byte)(225)), unchecked((byte)(57)), unchecked((byte)(202)), unchecked((byte)(213)), unchecked((byte)(71)), unchecked((byte)(93)), unchecked((byte)(61)), unchecked((byte)(217)), unchecked((byte)(1)), unchecked((byte)(90)), unchecked((byte)(214)), unchecked((byte)(81)), unchecked((byte)(86)), unchecked((byte)(108)), unchecked((byte)(77)), unchecked((byte)(139)), unchecked((byte)(13)), unchecked((byte)(154)), unchecked((byte)(102)), unchecked((byte)(251)), unchecked((byte)(204)), unchecked((byte)(176)), unchecked((byte)(45)), unchecked((byte)(116)), unchecked((byte)(18)), unchecked((byte)(43)), unchecked((byte)(32)), unchecked((byte)(240)), unchecked((byte)(177)), unchecked((byte)(132)), unchecked((byte)(153)), unchecked((byte)(223)), unchecked((byte)(76)), unchecked((byte)(203)), unchecked((byte)(194)), unchecked((byte)(52)), unchecked((byte)(126)), unchecked((byte)(118)), unchecked((byte)(5)), unchecked((byte)(109)), unchecked((byte)(183)), unchecked((byte)(169)), unchecked((byte)(49)), unchecked((byte)(209)), unchecked((byte)(23)), unchecked((byte)(4)), unchecked((byte)(215)), unchecked((byte)(20)), unchecked((byte)(88)), unchecked((byte)(58)), unchecked((byte)(97)), unchecked((byte)(222)), unchecked((byte)(27)), unchecked((byte)(17)), unchecked((byte)(28)), unchecked((byte)(50)), unchecked((byte)(15)), unchecked((byte)(156)), unchecked((byte)(22)), unchecked((byte)(83)), unchecked((byte)(24)), unchecked((byte)(242)), unchecked((byte)(34)), unchecked((byte)(254)), unchecked((byte)(68)), unchecked((byte)(207)), unchecked((byte)(178)), unchecked((byte)(195)), unchecked((byte)(181)), unchecked((byte)(122)), unchecked((byte)(145)), unchecked((byte)(36)), unchecked((byte)(8)), unchecked((byte)(232)), unchecked((byte)(168)), unchecked((byte)(96)), unchecked((byte)(252)), unchecked((byte)(105)), unchecked((byte)(80)), unchecked((byte)(170)), unchecked((byte)(208)), unchecked((byte)(160)), unchecked((byte)(125)), unchecked((byte)(161)), unchecked((byte)(137)), unchecked((byte)(98)), unchecked((byte)(151)), unchecked((byte)(84)), unchecked((byte)(91)), unchecked((byte)(30)), unchecked((byte)(149)), unchecked((byte)(224)), unchecked((byte)(255)), unchecked((byte)(100)), unchecked((byte)(210)), unchecked((byte)(16)), unchecked((byte)(196)), unchecked((byte)(0)), unchecked((byte)(72)), unchecked((byte)(163)), unchecked((byte)(247)), unchecked((byte)(117)), unchecked((byte)(219)), unchecked((byte)(138)), unchecked((byte)(3)), unchecked((byte)(230)), unchecked((byte)(218)), unchecked((byte)(9)), unchecked((byte)(63)), unchecked((byte)(221)), unchecked((byte)(148)), unchecked((byte)(135)), unchecked((byte)(92)), unchecked((byte)(131)), unchecked((byte)(2)), unchecked((byte)(205)), unchecked((byte)(74)), unchecked((byte)(144)), unchecked((byte)(51)), unchecked((byte)(115)), unchecked((byte)(103)), unchecked((byte)(246)), unchecked((byte)(243)), unchecked((byte)(157)), unchecked((byte)(127)), unchecked((byte)(191)), unchecked((byte)(226)), unchecked((byte)(82)), unchecked((byte)(155)), unchecked((byte)(216)), unchecked((byte)(38)), unchecked((byte)(200)), unchecked((byte)(55)), unchecked((byte)(198)), unchecked((byte)(59)), unchecked((byte)(129)), unchecked((byte)(150)), unchecked((byte)(111)), unchecked((byte)(75)), unchecked((byte)(19)), unchecked((byte)(190)), unchecked((byte)(99)), unchecked((byte)(46)), unchecked((byte)(233)), unchecked((byte)(121)), unchecked((byte)(167)), unchecked((byte)(140)), unchecked((byte)(159)), unchecked((byte)(110)), unchecked((byte)(188)), unchecked((byte)(142)), unchecked((byte)(41)), unchecked((byte)(245)), unchecked((byte)(249)), unchecked((byte)(182)), unchecked((byte)(47)), unchecked((byte)(253)), unchecked((byte)(180)), unchecked((byte)(89)), unchecked((byte)(120)), unchecked((byte)(152)), unchecked((byte)(6)), unchecked((byte)(106)), unchecked((byte)(231)), unchecked((byte)(70)), unchecked((byte)(113)), unchecked((byte)(186)), unchecked((byte)(212)), unchecked((byte)(37)), unchecked((byte)(171)), unchecked((byte)(66)), unchecked((byte)(136)), unchecked((byte)(162)), unchecked((byte)(141)), unchecked((byte)(250)), unchecked((byte)(114)), unchecked((byte)(7)), unchecked((byte)(185)), unchecked((byte)(85)), unchecked((byte)(248)), unchecked((byte)(238)), unchecked((byte)(172)), unchecked((byte)(10)), unchecked((byte)(54)), unchecked((byte)(73)), unchecked((byte)(42)), unchecked((byte)(104)), unchecked((byte)(60)), unchecked((byte)(56)), unchecked((byte)(241)), unchecked((byte)(164)), unchecked((byte)(64)), unchecked((byte)(40)), unchecked((byte)(211)), unchecked((byte)(123)), unchecked((byte)(187)), unchecked((byte)(201)), unchecked((byte)(67)), unchecked((byte)(193)), unchecked((byte)(21)), unchecked((byte)(227)), unchecked((byte)(173)), unchecked((byte)(244)), unchecked((byte)(119)), unchecked((byte)(199)), unchecked((byte)(128)), unchecked((byte)(158)) };

	private static int RightRotate(int x, int s) {
		return (((x) >>> (s)) + ((x) << (32 - s)));
	}

	private static int LeftRotate(int x, int s) {
		return ((x) << (s)) + ((x) >>> (32 - s));
	}

	private static void Roldq(int rot, int[] ki, int ioff, int[] ko, int ooff) {
		ko[0 + ooff] = (ki[0 + ioff] << rot) | (ki[1 + ioff] >>> (32 - rot));
		ko[1 + ooff] = (ki[1 + ioff] << rot) | (ki[2 + ioff] >>> (32 - rot));
		ko[2 + ooff] = (ki[2 + ioff] << rot) | (ki[3 + ioff] >>> (32 - rot));
		ko[3 + ooff] = (ki[3 + ioff] << rot) | (ki[0 + ioff] >>> (32 - rot));
		ki[0 + ioff] = ko[0 + ooff];
		ki[1 + ioff] = ko[1 + ooff];
		ki[2 + ioff] = ko[2 + ooff];
		ki[3 + ioff] = ko[3 + ooff];
	}

	private static void Decroldq(int rot, int[] ki, int ioff, int[] ko, int ooff) {
		ko[2 + ooff] = (ki[0 + ioff] << rot) | (ki[1 + ioff] >>> (32 - rot));
		ko[3 + ooff] = (ki[1 + ioff] << rot) | (ki[2 + ioff] >>> (32 - rot));
		ko[0 + ooff] = (ki[2 + ioff] << rot) | (ki[3 + ioff] >>> (32 - rot));
		ko[1 + ooff] = (ki[3 + ioff] << rot) | (ki[0 + ioff] >>> (32 - rot));
		ki[0 + ioff] = ko[2 + ooff];
		ki[1 + ioff] = ko[3 + ooff];
		ki[2 + ioff] = ko[0 + ooff];
		ki[3 + ioff] = ko[1 + ooff];
	}

	private static void Roldqo32(int rot, int[] ki, int ioff, int[] ko, int ooff) {
		ko[0 + ooff] = (ki[1 + ioff] << (rot - 32)) | (ki[2 + ioff] >>> (64 - rot));
		ko[1 + ooff] = (ki[2 + ioff] << (rot - 32)) | (ki[3 + ioff] >>> (64 - rot));
		ko[2 + ooff] = (ki[3 + ioff] << (rot - 32)) | (ki[0 + ioff] >>> (64 - rot));
		ko[3 + ooff] = (ki[0 + ioff] << (rot - 32)) | (ki[1 + ioff] >>> (64 - rot));
		ki[0 + ioff] = ko[0 + ooff];
		ki[1 + ioff] = ko[1 + ooff];
		ki[2 + ioff] = ko[2 + ooff];
		ki[3 + ioff] = ko[3 + ooff];
	}

	private static void Decroldqo32(int rot, int[] ki, int ioff, int[] ko, int ooff) {
		ko[2 + ooff] = (ki[1 + ioff] << (rot - 32)) | (ki[2 + ioff] >>> (64 - rot));
		ko[3 + ooff] = (ki[2 + ioff] << (rot - 32)) | (ki[3 + ioff] >>> (64 - rot));
		ko[0 + ooff] = (ki[3 + ioff] << (rot - 32)) | (ki[0 + ioff] >>> (64 - rot));
		ko[1 + ooff] = (ki[0 + ioff] << (rot - 32)) | (ki[1 + ioff] >>> (64 - rot));
		ki[0 + ioff] = ko[2 + ooff];
		ki[1 + ioff] = ko[3 + ooff];
		ki[2 + ioff] = ko[0 + ooff];
		ki[3 + ioff] = ko[1 + ooff];
	}

	private int Bytes2int(byte[] src, int offset) {
		int word = 0;
		for (int i = 0; i < 4; i++) {
			word = (word << 8) + (src[i + offset] & MASK8);
		}
		return word;
	}

	private void Int2bytes(int word, byte[] dst, int offset) {
		for (int i = 0; i < 4; i++) {
			dst[(3 - i) + offset] = (byte)word;
			word >>>= 8;
		}
	}

	private int Sbox2(int x) {
		return (Bytes.RotateLeft(SBOX1[x], 1) & MASK8);
	}

	private int Sbox3(int x) {
		return (Bytes.RotateLeft(SBOX1[x], 7) & MASK8);
	}

	private int Sbox4(int x) {
		return (SBOX1[((int)(sbyte)Bytes.RotateLeft((byte)x, 1) & MASK8)] & MASK8);
	}

	private void CamelliaF2(int[] s, int[] skey, int keyoff) {
		int t1;
		int t2;
		int u;
		int v;
		t1 = s[0] ^ skey[0 + keyoff];
		u = Sbox4((t1 & MASK8));
		u |= (Sbox3(((t1 >>> 8) & MASK8)) << 8);
		u |= (Sbox2(((t1 >>> 16) & MASK8)) << 16);
		u |= ((int)(SBOX1[((t1 >>> 24) & MASK8)] & MASK8) << 24);
		t2 = s[1] ^ skey[1 + keyoff];
		v = (int)(sbyte)SBOX1[(t2 & MASK8)] & MASK8;
		v |= (Sbox4(((t2 >>> 8) & MASK8)) << 8);
		v |= (Sbox3(((t2 >>> 16) & MASK8)) << 16);
		v |= (Sbox2(((t2 >>> 24) & MASK8)) << 24);
		v = LeftRotate(v, 8);
		u ^= v;
		v = LeftRotate(v, 8) ^ u;
		u = RightRotate(u, 8) ^ v;
		s[2] ^= LeftRotate(v, 16) ^ u;
		s[3] ^= LeftRotate(u, 8);
		t1 = s[2] ^ skey[2 + keyoff];
		u = Sbox4((t1 & MASK8));
		u |= Sbox3(((t1 >>> 8) & MASK8)) << 8;
		u |= Sbox2(((t1 >>> 16) & MASK8)) << 16;
		u |= ((int)(sbyte)SBOX1[((t1 >>> 24) & MASK8)] & MASK8) << 24;
		t2 = s[3] ^ skey[3 + keyoff];
		v = ((int)(sbyte)SBOX1[(t2 & MASK8)] & MASK8);
		v |= Sbox4(((t2 >>> 8) & MASK8)) << 8;
		v |= Sbox3(((t2 >>> 16) & MASK8)) << 16;
		v |= Sbox2(((t2 >>> 24) & MASK8)) << 24;
		v = LeftRotate(v, 8);
		u ^= v;
		v = LeftRotate(v, 8) ^ u;
		u = RightRotate(u, 8) ^ v;
		s[0] ^= LeftRotate(v, 16) ^ u;
		s[1] ^= LeftRotate(u, 8);
	}

	private void CamelliaFLs(int[] s, int[] fkey, int keyoff) {
		s[1] ^= LeftRotate(s[0] & fkey[0 + keyoff], 1);
		s[0] ^= fkey[1 + keyoff] | s[1];
		s[2] ^= fkey[3 + keyoff] | s[3];
		s[3] ^= LeftRotate(fkey[2 + keyoff] & s[2], 1);
	}

	private void SetKey(bool forEncryption, byte[] key) {
		this.forEncryption = forEncryption;
		int[] k = new int[8];
		int[] ka = new int[4];
		int[] kb = new int[4];
		int[] t = new int[4];
		_keySize = key.Length;
		switch (key.Length) {
		case 16:
			k[0] = Bytes2int(key, 0);
			k[1] = Bytes2int(key, 4);
			k[2] = Bytes2int(key, 8);
			k[3] = Bytes2int(key, 12);
			k[4] = k[5] = k[6] = k[7] = 0;
			break;
		case 24:
			k[0] = Bytes2int(key, 0);
			k[1] = Bytes2int(key, 4);
			k[2] = Bytes2int(key, 8);
			k[3] = Bytes2int(key, 12);
			k[4] = Bytes2int(key, 16);
			k[5] = Bytes2int(key, 20);
			k[6] = ~k[4];
			k[7] = ~k[5];
			break;
		case 32:
			k[0] = Bytes2int(key, 0);
			k[1] = Bytes2int(key, 4);
			k[2] = Bytes2int(key, 8);
			k[3] = Bytes2int(key, 12);
			k[4] = Bytes2int(key, 16);
			k[5] = Bytes2int(key, 20);
			k[6] = Bytes2int(key, 24);
			k[7] = Bytes2int(key, 28);
			break;
		default:
			throw new System.ArgumentException("key sizes are only 16/24/32 bytes.");
		}
		for (int i = 0; i < 4; i++) {
			ka[i] = k[i] ^ k[i + 4];
		}
		/* compute KA */
		CamelliaF2(ka, SIGMA, 0);
		for (int i = 0; i < 4; i++) {
			ka[i] ^= k[i];
		}
		CamelliaF2(ka, SIGMA, 4);
		if (_keySize == 16) {
			if (forEncryption) {
				/* KL dependant keys */
				kw[0] = k[0];
				kw[1] = k[1];
				kw[2] = k[2];
				kw[3] = k[3];
				Roldq(15, k, 0, subkey, 4);
				Roldq(30, k, 0, subkey, 12);
				Roldq(15, k, 0, t, 0);
				subkey[18] = t[2];
				subkey[19] = t[3];
				Roldq(17, k, 0, ke, 4);
				Roldq(17, k, 0, subkey, 24);
				Roldq(17, k, 0, subkey, 32);
				/* KA dependant keys */
				subkey[0] = ka[0];
				subkey[1] = ka[1];
				subkey[2] = ka[2];
				subkey[3] = ka[3];
				Roldq(15, ka, 0, subkey, 8);
				Roldq(15, ka, 0, ke, 0);
				Roldq(15, ka, 0, t, 0);
				subkey[16] = t[0];
				subkey[17] = t[1];
				Roldq(15, ka, 0, subkey, 20);
				Roldqo32(34, ka, 0, subkey, 28);
				Roldq(17, ka, 0, kw, 4);
			}
			else {
				// decryption
				/* KL dependant keys */
				kw[4] = k[0];
				kw[5] = k[1];
				kw[6] = k[2];
				kw[7] = k[3];
				Decroldq(15, k, 0, subkey, 28);
				Decroldq(30, k, 0, subkey, 20);
				Decroldq(15, k, 0, t, 0);
				subkey[16] = t[0];
				subkey[17] = t[1];
				Decroldq(17, k, 0, ke, 0);
				Decroldq(17, k, 0, subkey, 8);
				Decroldq(17, k, 0, subkey, 0);
				/* KA dependant keys */
				subkey[34] = ka[0];
				subkey[35] = ka[1];
				subkey[32] = ka[2];
				subkey[33] = ka[3];
				Decroldq(15, ka, 0, subkey, 24);
				Decroldq(15, ka, 0, ke, 4);
				Decroldq(15, ka, 0, t, 0);
				subkey[18] = t[2];
				subkey[19] = t[3];
				Decroldq(15, ka, 0, subkey, 12);
				Decroldqo32(34, ka, 0, subkey, 4);
				Roldq(17, ka, 0, kw, 0);
			}
		}
		else {
			// 192bit or 256bit
			/* compute KB */
			for (int i = 0; i < 4; i++) {
				kb[i] = ka[i] ^ k[i + 4];
			}
			CamelliaF2(kb, SIGMA, 8);
			if (forEncryption) {
				/* KL dependant keys */
				kw[0] = k[0];
				kw[1] = k[1];
				kw[2] = k[2];
				kw[3] = k[3];
				Roldqo32(45, k, 0, subkey, 16);
				Roldq(15, k, 0, ke, 4);
				Roldq(17, k, 0, subkey, 32);
				Roldqo32(34, k, 0, subkey, 44);
				/* KR dependant keys */
				Roldq(15, k, 4, subkey, 4);
				Roldq(15, k, 4, ke, 0);
				Roldq(30, k, 4, subkey, 24);
				Roldqo32(34, k, 4, subkey, 36);
				/* KA dependant keys */
				Roldq(15, ka, 0, subkey, 8);
				Roldq(30, ka, 0, subkey, 20);
				/* 32bit rotation */
				ke[8] = ka[1];
				ke[9] = ka[2];
				ke[10] = ka[3];
				ke[11] = ka[0];
				Roldqo32(49, ka, 0, subkey, 40);
				/* KB dependant keys */
				subkey[0] = kb[0];
				subkey[1] = kb[1];
				subkey[2] = kb[2];
				subkey[3] = kb[3];
				Roldq(30, kb, 0, subkey, 12);
				Roldq(30, kb, 0, subkey, 28);
				Roldqo32(51, kb, 0, kw, 4);
			}
			else {
				// decryption
				/* KL dependant keys */
				kw[4] = k[0];
				kw[5] = k[1];
				kw[6] = k[2];
				kw[7] = k[3];
				Decroldqo32(45, k, 0, subkey, 28);
				Decroldq(15, k, 0, ke, 4);
				Decroldq(17, k, 0, subkey, 12);
				Decroldqo32(34, k, 0, subkey, 0);
				/* KR dependant keys */
				Decroldq(15, k, 4, subkey, 40);
				Decroldq(15, k, 4, ke, 8);
				Decroldq(30, k, 4, subkey, 20);
				Decroldqo32(34, k, 4, subkey, 8);
				/* KA dependant keys */
				Decroldq(15, ka, 0, subkey, 36);
				Decroldq(30, ka, 0, subkey, 24);
				/* 32bit rotation */
				ke[2] = ka[1];
				ke[3] = ka[2];
				ke[0] = ka[3];
				ke[1] = ka[0];
				Decroldqo32(49, ka, 0, subkey, 4);
				/* KB dependant keys */
				subkey[46] = kb[0];
				subkey[47] = kb[1];
				subkey[44] = kb[2];
				subkey[45] = kb[3];
				Decroldq(30, kb, 0, subkey, 32);
				Decroldq(30, kb, 0, subkey, 16);
				Roldqo32(51, kb, 0, kw, 0);
			}
		}
	}

	private int ProcessBlock128(byte[] @in, int inOff, byte[] @out, int outOff) {
		int[] state = new int[4];
		for (int i = 0; i < 4; i++) {
			state[i] = Bytes2int(@in, inOff + (i * 4)) ^ kw[i];
		}
		CamelliaF2(state, subkey, 0);
		CamelliaF2(state, subkey, 4);
		CamelliaF2(state, subkey, 8);
		CamelliaFLs(state, ke, 0);
		CamelliaF2(state, subkey, 12);
		CamelliaF2(state, subkey, 16);
		CamelliaF2(state, subkey, 20);
		CamelliaFLs(state, ke, 4);
		CamelliaF2(state, subkey, 24);
		CamelliaF2(state, subkey, 28);
		CamelliaF2(state, subkey, 32);
		state[2] ^= kw[4];
		state[3] ^= kw[5];
		state[0] ^= kw[6];
		state[1] ^= kw[7];
		Int2bytes(state[2], @out, outOff);
		Int2bytes(state[3], @out, outOff + 4);
		Int2bytes(state[0], @out, outOff + 8);
		Int2bytes(state[1], @out, outOff + 12);
		return BLOCK_SIZE;
	}

	private int ProcessBlock192or256(byte[] @in, int inOff, byte[] @out, int outOff) {
		int[] state = new int[4];
		for (int i = 0; i < 4; i++) {
			state[i] = Bytes2int(@in, inOff + (i * 4)) ^ kw[i];
		}
		CamelliaF2(state, subkey, 0);
		CamelliaF2(state, subkey, 4);
		CamelliaF2(state, subkey, 8);
		CamelliaFLs(state, ke, 0);
		CamelliaF2(state, subkey, 12);
		CamelliaF2(state, subkey, 16);
		CamelliaF2(state, subkey, 20);
		CamelliaFLs(state, ke, 4);
		CamelliaF2(state, subkey, 24);
		CamelliaF2(state, subkey, 28);
		CamelliaF2(state, subkey, 32);
		CamelliaFLs(state, ke, 8);
		CamelliaF2(state, subkey, 36);
		CamelliaF2(state, subkey, 40);
		CamelliaF2(state, subkey, 44);
		state[2] ^= kw[4];
		state[3] ^= kw[5];
		state[0] ^= kw[6];
		state[1] ^= kw[7];
		Int2bytes(state[2], @out, outOff);
		Int2bytes(state[3], @out, outOff + 4);
		Int2bytes(state[0], @out, outOff + 8);
		Int2bytes(state[1], @out, outOff + 12);
		return BLOCK_SIZE;
	}

	public CamelliaLightEngine() {
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(AlgorithmName, BitsOfSecurity()));
	}

	public virtual string AlgorithmName {
		get {
			return "Camellia";
		}
	}

	public virtual int GetBlockSize() {
		return BLOCK_SIZE;
	}

	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		if (!(@params is KeyParameter)) {
			throw new System.ArgumentException("only simple KeyParameter expected.");
		}
		SetKey(forEncryption, ((KeyParameter)@params).Key);
		initialized = true;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(AlgorithmName, BitsOfSecurity(), @params, Utils.GetPurpose(forEncryption)));
	}

	public virtual int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if (!initialized) {
			throw new System.InvalidOperationException("Camellia is not initialized");
		}
		if ((inOff + BLOCK_SIZE) > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		if ((outOff + BLOCK_SIZE) > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		if (_keySize == 16) {
			return ProcessBlock128(@in, inOff, @out, outOff);
		}
		else {
			return ProcessBlock192or256(@in, inOff, @out, outOff);
		}
	}

	public virtual void Reset() {
	}

	private int BitsOfSecurity() {
		return _keySize * 8;
	}
}
