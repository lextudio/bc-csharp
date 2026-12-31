namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>an implementation of the AES (Rijndael), from FIPS-197.</summary>
/// <remarks>
/// <para>
/// For further details see: <see href="https://csrc.nist.gov/encryption/aes/">https://csrc.nist.gov/encryption/aes/</see>.
///
/// This implementation is based on optimizations from Dr. Brian Gladman's paper and C code at
/// <see href="https://fp.gladman.plus.com/cryptography_technology/rijndael/">https://fp.gladman.plus.com/cryptography_technology/rijndael/</see>
///
/// There are three levels of tradeoff of speed vs memory
/// Because java has no preprocessor, they are written as three separate classes from which to choose
///
/// The fastest uses 8Kbytes of static tables to precompute round calculations, 4 256 word tables for encryption
/// and 4 for decryption.
///
/// The middle performance version uses only one 256 word table for each, for a total of 2Kbytes,
/// adding 12 rotate operations per round to compute the values contained in the other tables from
/// the contents of the first
///
/// The slowest version uses no static tables at all and computes the values
/// in each round.
/// </para><para>
/// This file contains the slowest performance version with no static tables
/// for round precomputation, but it has the smallest foot print.</para>
/// </remarks>
public partial class AesLightEngine : IBlockCipher {
	// The S box
	private static readonly byte[] S = new byte[] { unchecked((byte)(99)), unchecked((byte)(124)), unchecked((byte)(119)), unchecked((byte)(123)), unchecked((byte)(242)), unchecked((byte)(107)), unchecked((byte)(111)), unchecked((byte)(197)), unchecked((byte)(48)), unchecked((byte)(1)), unchecked((byte)(103)), unchecked((byte)(43)), unchecked((byte)(254)), unchecked((byte)(215)), unchecked((byte)(171)), unchecked((byte)(118)), unchecked((byte)(202)), unchecked((byte)(130)), unchecked((byte)(201)), unchecked((byte)(125)), unchecked((byte)(250)), unchecked((byte)(89)), unchecked((byte)(71)), unchecked((byte)(240)), unchecked((byte)(173)), unchecked((byte)(212)), unchecked((byte)(162)), unchecked((byte)(175)), unchecked((byte)(156)), unchecked((byte)(164)), unchecked((byte)(114)), unchecked((byte)(192)), unchecked((byte)(183)), unchecked((byte)(253)), unchecked((byte)(147)), unchecked((byte)(38)), unchecked((byte)(54)), unchecked((byte)(63)), unchecked((byte)(247)), unchecked((byte)(204)), unchecked((byte)(52)), unchecked((byte)(165)), unchecked((byte)(229)), unchecked((byte)(241)), unchecked((byte)(113)), unchecked((byte)(216)), unchecked((byte)(49)), unchecked((byte)(21)), unchecked((byte)(4)), unchecked((byte)(199)), unchecked((byte)(35)), unchecked((byte)(195)), unchecked((byte)(24)), unchecked((byte)(150)), unchecked((byte)(5)), unchecked((byte)(154)), unchecked((byte)(7)), unchecked((byte)(18)), unchecked((byte)(128)), unchecked((byte)(226)), unchecked((byte)(235)), unchecked((byte)(39)), unchecked((byte)(178)), unchecked((byte)(117)), unchecked((byte)(9)), unchecked((byte)(131)), unchecked((byte)(44)), unchecked((byte)(26)), unchecked((byte)(27)), unchecked((byte)(110)), unchecked((byte)(90)), unchecked((byte)(160)), unchecked((byte)(82)), unchecked((byte)(59)), unchecked((byte)(214)), unchecked((byte)(179)), unchecked((byte)(41)), unchecked((byte)(227)), unchecked((byte)(47)), unchecked((byte)(132)), unchecked((byte)(83)), unchecked((byte)(209)), unchecked((byte)(0)), unchecked((byte)(237)), unchecked((byte)(32)), unchecked((byte)(252)), unchecked((byte)(177)), unchecked((byte)(91)), unchecked((byte)(106)), unchecked((byte)(203)), unchecked((byte)(190)), unchecked((byte)(57)), unchecked((byte)(74)), unchecked((byte)(76)), unchecked((byte)(88)), unchecked((byte)(207)), unchecked((byte)(208)), unchecked((byte)(239)), unchecked((byte)(170)), unchecked((byte)(251)), unchecked((byte)(67)), unchecked((byte)(77)), unchecked((byte)(51)), unchecked((byte)(133)), unchecked((byte)(69)), unchecked((byte)(249)), unchecked((byte)(2)), unchecked((byte)(127)), unchecked((byte)(80)), unchecked((byte)(60)), unchecked((byte)(159)), unchecked((byte)(168)), unchecked((byte)(81)), unchecked((byte)(163)), unchecked((byte)(64)), unchecked((byte)(143)), unchecked((byte)(146)), unchecked((byte)(157)), unchecked((byte)(56)), unchecked((byte)(245)), unchecked((byte)(188)), unchecked((byte)(182)), unchecked((byte)(218)), unchecked((byte)(33)), unchecked((byte)(16)), unchecked((byte)(255)), unchecked((byte)(243)), unchecked((byte)(210)), unchecked((byte)(205)), unchecked((byte)(12)), unchecked((byte)(19)), unchecked((byte)(236)), unchecked((byte)(95)), unchecked((byte)(151)), unchecked((byte)(68)), unchecked((byte)(23)), unchecked((byte)(196)), unchecked((byte)(167)), unchecked((byte)(126)), unchecked((byte)(61)), unchecked((byte)(100)), unchecked((byte)(93)), unchecked((byte)(25)), unchecked((byte)(115)), unchecked((byte)(96)), unchecked((byte)(129)), unchecked((byte)(79)), unchecked((byte)(220)), unchecked((byte)(34)), unchecked((byte)(42)), unchecked((byte)(144)), unchecked((byte)(136)), unchecked((byte)(70)), unchecked((byte)(238)), unchecked((byte)(184)), unchecked((byte)(20)), unchecked((byte)(222)), unchecked((byte)(94)), unchecked((byte)(11)), unchecked((byte)(219)), unchecked((byte)(224)), unchecked((byte)(50)), unchecked((byte)(58)), unchecked((byte)(10)), unchecked((byte)(73)), unchecked((byte)(6)), unchecked((byte)(36)), unchecked((byte)(92)), unchecked((byte)(194)), unchecked((byte)(211)), unchecked((byte)(172)), unchecked((byte)(98)), unchecked((byte)(145)), unchecked((byte)(149)), unchecked((byte)(228)), unchecked((byte)(121)), unchecked((byte)(231)), unchecked((byte)(200)), unchecked((byte)(55)), unchecked((byte)(109)), unchecked((byte)(141)), unchecked((byte)(213)), unchecked((byte)(78)), unchecked((byte)(169)), unchecked((byte)(108)), unchecked((byte)(86)), unchecked((byte)(244)), unchecked((byte)(234)), unchecked((byte)(101)), unchecked((byte)(122)), unchecked((byte)(174)), unchecked((byte)(8)), unchecked((byte)(186)), unchecked((byte)(120)), unchecked((byte)(37)), unchecked((byte)(46)), unchecked((byte)(28)), unchecked((byte)(166)), unchecked((byte)(180)), unchecked((byte)(198)), unchecked((byte)(232)), unchecked((byte)(221)), unchecked((byte)(116)), unchecked((byte)(31)), unchecked((byte)(75)), unchecked((byte)(189)), unchecked((byte)(139)), unchecked((byte)(138)), unchecked((byte)(112)), unchecked((byte)(62)), unchecked((byte)(181)), unchecked((byte)(102)), unchecked((byte)(72)), unchecked((byte)(3)), unchecked((byte)(246)), unchecked((byte)(14)), unchecked((byte)(97)), unchecked((byte)(53)), unchecked((byte)(87)), unchecked((byte)(185)), unchecked((byte)(134)), unchecked((byte)(193)), unchecked((byte)(29)), unchecked((byte)(158)), unchecked((byte)(225)), unchecked((byte)(248)), unchecked((byte)(152)), unchecked((byte)(17)), unchecked((byte)(105)), unchecked((byte)(217)), unchecked((byte)(142)), unchecked((byte)(148)), unchecked((byte)(155)), unchecked((byte)(30)), unchecked((byte)(135)), unchecked((byte)(233)), unchecked((byte)(206)), unchecked((byte)(85)), unchecked((byte)(40)), unchecked((byte)(223)), unchecked((byte)(140)), unchecked((byte)(161)), unchecked((byte)(137)), unchecked((byte)(13)), unchecked((byte)(191)), unchecked((byte)(230)), unchecked((byte)(66)), unchecked((byte)(104)), unchecked((byte)(65)), unchecked((byte)(153)), unchecked((byte)(45)), unchecked((byte)(15)), unchecked((byte)(176)), unchecked((byte)(84)), unchecked((byte)(187)), unchecked((byte)(22)) };

	// The inverse S-box
	private static readonly byte[] Si = new byte[] { unchecked((byte)(82)), unchecked((byte)(9)), unchecked((byte)(106)), unchecked((byte)(213)), unchecked((byte)(48)), unchecked((byte)(54)), unchecked((byte)(165)), unchecked((byte)(56)), unchecked((byte)(191)), unchecked((byte)(64)), unchecked((byte)(163)), unchecked((byte)(158)), unchecked((byte)(129)), unchecked((byte)(243)), unchecked((byte)(215)), unchecked((byte)(251)), unchecked((byte)(124)), unchecked((byte)(227)), unchecked((byte)(57)), unchecked((byte)(130)), unchecked((byte)(155)), unchecked((byte)(47)), unchecked((byte)(255)), unchecked((byte)(135)), unchecked((byte)(52)), unchecked((byte)(142)), unchecked((byte)(67)), unchecked((byte)(68)), unchecked((byte)(196)), unchecked((byte)(222)), unchecked((byte)(233)), unchecked((byte)(203)), unchecked((byte)(84)), unchecked((byte)(123)), unchecked((byte)(148)), unchecked((byte)(50)), unchecked((byte)(166)), unchecked((byte)(194)), unchecked((byte)(35)), unchecked((byte)(61)), unchecked((byte)(238)), unchecked((byte)(76)), unchecked((byte)(149)), unchecked((byte)(11)), unchecked((byte)(66)), unchecked((byte)(250)), unchecked((byte)(195)), unchecked((byte)(78)), unchecked((byte)(8)), unchecked((byte)(46)), unchecked((byte)(161)), unchecked((byte)(102)), unchecked((byte)(40)), unchecked((byte)(217)), unchecked((byte)(36)), unchecked((byte)(178)), unchecked((byte)(118)), unchecked((byte)(91)), unchecked((byte)(162)), unchecked((byte)(73)), unchecked((byte)(109)), unchecked((byte)(139)), unchecked((byte)(209)), unchecked((byte)(37)), unchecked((byte)(114)), unchecked((byte)(248)), unchecked((byte)(246)), unchecked((byte)(100)), unchecked((byte)(134)), unchecked((byte)(104)), unchecked((byte)(152)), unchecked((byte)(22)), unchecked((byte)(212)), unchecked((byte)(164)), unchecked((byte)(92)), unchecked((byte)(204)), unchecked((byte)(93)), unchecked((byte)(101)), unchecked((byte)(182)), unchecked((byte)(146)), unchecked((byte)(108)), unchecked((byte)(112)), unchecked((byte)(72)), unchecked((byte)(80)), unchecked((byte)(253)), unchecked((byte)(237)), unchecked((byte)(185)), unchecked((byte)(218)), unchecked((byte)(94)), unchecked((byte)(21)), unchecked((byte)(70)), unchecked((byte)(87)), unchecked((byte)(167)), unchecked((byte)(141)), unchecked((byte)(157)), unchecked((byte)(132)), unchecked((byte)(144)), unchecked((byte)(216)), unchecked((byte)(171)), unchecked((byte)(0)), unchecked((byte)(140)), unchecked((byte)(188)), unchecked((byte)(211)), unchecked((byte)(10)), unchecked((byte)(247)), unchecked((byte)(228)), unchecked((byte)(88)), unchecked((byte)(5)), unchecked((byte)(184)), unchecked((byte)(179)), unchecked((byte)(69)), unchecked((byte)(6)), unchecked((byte)(208)), unchecked((byte)(44)), unchecked((byte)(30)), unchecked((byte)(143)), unchecked((byte)(202)), unchecked((byte)(63)), unchecked((byte)(15)), unchecked((byte)(2)), unchecked((byte)(193)), unchecked((byte)(175)), unchecked((byte)(189)), unchecked((byte)(3)), unchecked((byte)(1)), unchecked((byte)(19)), unchecked((byte)(138)), unchecked((byte)(107)), unchecked((byte)(58)), unchecked((byte)(145)), unchecked((byte)(17)), unchecked((byte)(65)), unchecked((byte)(79)), unchecked((byte)(103)), unchecked((byte)(220)), unchecked((byte)(234)), unchecked((byte)(151)), unchecked((byte)(242)), unchecked((byte)(207)), unchecked((byte)(206)), unchecked((byte)(240)), unchecked((byte)(180)), unchecked((byte)(230)), unchecked((byte)(115)), unchecked((byte)(150)), unchecked((byte)(172)), unchecked((byte)(116)), unchecked((byte)(34)), unchecked((byte)(231)), unchecked((byte)(173)), unchecked((byte)(53)), unchecked((byte)(133)), unchecked((byte)(226)), unchecked((byte)(249)), unchecked((byte)(55)), unchecked((byte)(232)), unchecked((byte)(28)), unchecked((byte)(117)), unchecked((byte)(223)), unchecked((byte)(110)), unchecked((byte)(71)), unchecked((byte)(241)), unchecked((byte)(26)), unchecked((byte)(113)), unchecked((byte)(29)), unchecked((byte)(41)), unchecked((byte)(197)), unchecked((byte)(137)), unchecked((byte)(111)), unchecked((byte)(183)), unchecked((byte)(98)), unchecked((byte)(14)), unchecked((byte)(170)), unchecked((byte)(24)), unchecked((byte)(190)), unchecked((byte)(27)), unchecked((byte)(252)), unchecked((byte)(86)), unchecked((byte)(62)), unchecked((byte)(75)), unchecked((byte)(198)), unchecked((byte)(210)), unchecked((byte)(121)), unchecked((byte)(32)), unchecked((byte)(154)), unchecked((byte)(219)), unchecked((byte)(192)), unchecked((byte)(254)), unchecked((byte)(120)), unchecked((byte)(205)), unchecked((byte)(90)), unchecked((byte)(244)), unchecked((byte)(31)), unchecked((byte)(221)), unchecked((byte)(168)), unchecked((byte)(51)), unchecked((byte)(136)), unchecked((byte)(7)), unchecked((byte)(199)), unchecked((byte)(49)), unchecked((byte)(177)), unchecked((byte)(18)), unchecked((byte)(16)), unchecked((byte)(89)), unchecked((byte)(39)), unchecked((byte)(128)), unchecked((byte)(236)), unchecked((byte)(95)), unchecked((byte)(96)), unchecked((byte)(81)), unchecked((byte)(127)), unchecked((byte)(169)), unchecked((byte)(25)), unchecked((byte)(181)), unchecked((byte)(74)), unchecked((byte)(13)), unchecked((byte)(45)), unchecked((byte)(229)), unchecked((byte)(122)), unchecked((byte)(159)), unchecked((byte)(147)), unchecked((byte)(201)), unchecked((byte)(156)), unchecked((byte)(239)), unchecked((byte)(160)), unchecked((byte)(224)), unchecked((byte)(59)), unchecked((byte)(77)), unchecked((byte)(174)), unchecked((byte)(42)), unchecked((byte)(245)), unchecked((byte)(176)), unchecked((byte)(200)), unchecked((byte)(235)), unchecked((byte)(187)), unchecked((byte)(60)), unchecked((byte)(131)), unchecked((byte)(83)), unchecked((byte)(153)), unchecked((byte)(97)), unchecked((byte)(23)), unchecked((byte)(43)), unchecked((byte)(4)), unchecked((byte)(126)), unchecked((byte)(186)), unchecked((byte)(119)), unchecked((byte)(214)), unchecked((byte)(38)), unchecked((byte)(225)), unchecked((byte)(105)), unchecked((byte)(20)), unchecked((byte)(99)), unchecked((byte)(85)), unchecked((byte)(33)), unchecked((byte)(12)), unchecked((byte)(125)) };

	// vector used in calculating key schedule (powers of x in GF(256))
	private static readonly int[] rcon = new int[] { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91 };

	private static int Shift(int r, int shift) {
		return (r >>> shift) | (r << -shift);
	}

	/* multiply four bytes in GF(2^8) by 'x' {02} in parallel */
	private const int m1 = unchecked((int)0x80808080);

	private const int m2 = 0x7f7f7f7f;

	private const int m3 = 0x0000001b;

	private const int m4 = unchecked((int)0xC0C0C0C0);

	private const int m5 = 0x3f3f3f3f;

	private static int FFmulX(int x) {
		return (((x & m2) << 1) ^ (((x & m1) >>> 7) * m3));
	}

	private static int FFmulX2(int x) {
		int t0 = (x & m5) << 2;
		int t1 = (x & m4);
		t1 ^= (t1 >>> 1);
		return t0 ^ (t1 >>> 2) ^ (t1 >>> 5);
	}

	/*
	The following defines provide alternative definitions of FFmulX that might
	give improved performance if a fast 32-bit multiply is not available.

	private int FFmulX(int x) { int u = x & m1; u |= (u >> 1); return ((x & m2) << 1) ^ ((u >>> 3) | (u >>> 6)); }
	private static final int  m4 = 0x1b1b1b1b;
	private int FFmulX(int x) { int u = x & m1; return ((x & m2) << 1) ^ ((u - (u >>> 7)) & m4); }

	 */
	private static int Mcol(int x) {
		int t0;
		int t1;
		t0 = Shift(x, 8);
		t1 = x ^ t0;
		return Shift(t1, 16) ^ t0 ^ FFmulX(t1);
	}

	private static int Inv_mcol(int x) {
		int t0;
		int t1;
		t0 = x;
		t1 = t0 ^ Shift(t0, 8);
		t0 ^= FFmulX(t1);
		t1 ^= FFmulX2(t0);
		t0 ^= t1 ^ Shift(t1, 16);
		return t0;
	}

	private static int SubWord(int x) {
		return (S[x & 255] & 255 | ((S[(x >> 8) & 255] & 255) << 8) | ((S[(x >> 16) & 255] & 255) << 16) | (sbyte)S[(x >> 24) & 255] << 24);
	}

	/// <summary>
	/// Calculate the necessary round keys
	/// The number of calculations depends on key size and block size
	/// AES specified a fixed block size of 128 bits and key sizes 128/192/256 bits
	/// This code is written assuming those are the only possible values
	/// </summary>
	private int[][] GenerateWorkingKey(byte[] key, bool forEncryption) {
		int keyLen = key.Length;
		if (keyLen < 16 || keyLen > 32 || (keyLen & 7) != 0) {
			throw new System.ArgumentException("Key length not 128/192/256 bits.");
		}
		int KC = keyLen >>> 2;
		ROUNDS = KC + 6;
		// This is not always true for the generalized Rijndael that allows larger block sizes
		int[][] W = Arrays.New<int>(ROUNDS + 1, 4);
		// 4 words in a block
		switch (KC) {
		case 4:
			{
				int col0 = Pack.LittleEndianToInt(key, 0);
				W[0][0] = col0;
				int col1 = Pack.LittleEndianToInt(key, 4);
				W[0][1] = col1;
				int col2 = Pack.LittleEndianToInt(key, 8);
				W[0][2] = col2;
				int col3 = Pack.LittleEndianToInt(key, 12);
				W[0][3] = col3;
				for (int i = 1; i <= 10; ++i) {
					int colx = SubWord(Shift(col3, 8)) ^ rcon[i - 1];
					col0 ^= colx;
					W[i][0] = col0;
					col1 ^= col0;
					W[i][1] = col1;
					col2 ^= col1;
					W[i][2] = col2;
					col3 ^= col2;
					W[i][3] = col3;
				}
				break;
			}
		case 6:
			{
				int col0 = Pack.LittleEndianToInt(key, 0);
				W[0][0] = col0;
				int col1 = Pack.LittleEndianToInt(key, 4);
				W[0][1] = col1;
				int col2 = Pack.LittleEndianToInt(key, 8);
				W[0][2] = col2;
				int col3 = Pack.LittleEndianToInt(key, 12);
				W[0][3] = col3;
				int col4 = Pack.LittleEndianToInt(key, 16);
				int col5 = Pack.LittleEndianToInt(key, 20);
				int i = 1;
				int rcon = 1;
				int colx;
				for (; ; ) {
					W[i][0] = col4;
					W[i][1] = col5;
					colx = SubWord(Shift(col5, 8)) ^ rcon;
					rcon <<= 1;
					col0 ^= colx;
					W[i][2] = col0;
					col1 ^= col0;
					W[i][3] = col1;
					col2 ^= col1;
					W[i + 1][0] = col2;
					col3 ^= col2;
					W[i + 1][1] = col3;
					col4 ^= col3;
					W[i + 1][2] = col4;
					col5 ^= col4;
					W[i + 1][3] = col5;
					colx = SubWord(Shift(col5, 8)) ^ rcon;
					rcon <<= 1;
					col0 ^= colx;
					W[i + 2][0] = col0;
					col1 ^= col0;
					W[i + 2][1] = col1;
					col2 ^= col1;
					W[i + 2][2] = col2;
					col3 ^= col2;
					W[i + 2][3] = col3;
					if ((i += 3) >= 13) {
						break;
					}
					col4 ^= col3;
					col5 ^= col4;
				}
				break;
			}
		case 8:
			{
				int col0 = Pack.LittleEndianToInt(key, 0);
				W[0][0] = col0;
				int col1 = Pack.LittleEndianToInt(key, 4);
				W[0][1] = col1;
				int col2 = Pack.LittleEndianToInt(key, 8);
				W[0][2] = col2;
				int col3 = Pack.LittleEndianToInt(key, 12);
				W[0][3] = col3;
				int col4 = Pack.LittleEndianToInt(key, 16);
				W[1][0] = col4;
				int col5 = Pack.LittleEndianToInt(key, 20);
				W[1][1] = col5;
				int col6 = Pack.LittleEndianToInt(key, 24);
				W[1][2] = col6;
				int col7 = Pack.LittleEndianToInt(key, 28);
				W[1][3] = col7;
				int i = 2;
				int rcon = 1;
				int colx;
				for (; ; ) {
					colx = SubWord(Shift(col7, 8)) ^ rcon;
					rcon <<= 1;
					col0 ^= colx;
					W[i][0] = col0;
					col1 ^= col0;
					W[i][1] = col1;
					col2 ^= col1;
					W[i][2] = col2;
					col3 ^= col2;
					W[i][3] = col3;
					++i;
					if (i >= 15) {
						break;
					}
					colx = SubWord(col3);
					col4 ^= colx;
					W[i][0] = col4;
					col5 ^= col4;
					W[i][1] = col5;
					col6 ^= col5;
					W[i][2] = col6;
					col7 ^= col6;
					W[i][3] = col7;
					++i;
				}
				break;
			}
		default:
			{
				throw new System.InvalidOperationException("Should never get here");
			}
		}
		if (!forEncryption) {
			for (int j = 1; j < ROUNDS; j++) {
				for (int i = 0; i < 4; i++) {
					W[j][i] = Inv_mcol(W[j][i]);
				}
			}
		}
		return W;
	}

	private int ROUNDS;

	private int[][] WorkingKey = null;

	private bool forEncryption;

	private const int BLOCK_SIZE = 16;

	/// <summary>default constructor - 128 bit block size.</summary>
	public AesLightEngine() {
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(AlgorithmName, BitsOfSecurity()));
	}

	// clear a previous key schedule when the engine is re-keyed, rather than leaving it for the collector
	private static void ClearWorkingKey(int[][] workingKey) {
		if (workingKey != null) {
			for (int i = 0; i != workingKey.Length; i++) {
				global::Org.BouncyCastle.Utilities.Arrays.Clear(workingKey[i]);
			}
		}
	}

	/// <summary>initialise an AES cipher.</summary>
	/// <param name="forEncryption">whether or not we are for encryption.</param>
	/// <param name="params">the parameters required to set up the cipher.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the params argument is
	/// inappropriate.
	/// </remarks>
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		if (@params is KeyParameter) {
			int[][] newWorkingKey = GenerateWorkingKey(((KeyParameter)@params).Key, forEncryption);
			ClearWorkingKey(WorkingKey);
			WorkingKey = newWorkingKey;
			this.forEncryption = forEncryption;
			CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(AlgorithmName, BitsOfSecurity(), @params, Utils.GetPurpose(forEncryption)));
			return;
		}
		throw new System.ArgumentException("invalid parameter passed to AES init - " + @params.GetType().GetName());
	}

	public virtual string AlgorithmName {
		get {
			return "AES";
		}
	}

	public virtual int GetBlockSize() {
		return BLOCK_SIZE;
	}

	public virtual int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if (WorkingKey == null) {
			throw new System.InvalidOperationException("AES engine not initialised");
		}
		if (inOff > (@in.Length - BLOCK_SIZE)) {
			throw new DataLengthException("input buffer too short");
		}
		if (outOff > (@out.Length - BLOCK_SIZE)) {
			throw new OutputLengthException("output buffer too short");
		}
		if (forEncryption) {
			EncryptBlock(@in, inOff, @out, outOff, WorkingKey);
		}
		else {
			DecryptBlock(@in, inOff, @out, outOff, WorkingKey);
		}
		return BLOCK_SIZE;
	}

	public virtual void Reset() {
	}

	private void EncryptBlock(byte[] @in, int inOff, byte[] @out, int outOff, int[][] KW) {
		int C0 = Pack.LittleEndianToInt(@in, inOff + 0);
		int C1 = Pack.LittleEndianToInt(@in, inOff + 4);
		int C2 = Pack.LittleEndianToInt(@in, inOff + 8);
		int C3 = Pack.LittleEndianToInt(@in, inOff + 12);
		int t0 = C0 ^ KW[0][0];
		int t1 = C1 ^ KW[0][1];
		int t2 = C2 ^ KW[0][2];
		int r = 1;
		int r0;
		int r1;
		int r2;
		int r3 = C3 ^ KW[0][3];
		while (r < ROUNDS - 1) {
			r0 = Mcol((S[t0 & 255] & 255) ^ ((S[(t1 >> 8) & 255] & 255) << 8) ^ ((S[(t2 >> 16) & 255] & 255) << 16) ^ ((sbyte)S[(r3 >> 24) & 255] << 24)) ^ KW[r][0];
			r1 = Mcol((S[t1 & 255] & 255) ^ ((S[(t2 >> 8) & 255] & 255) << 8) ^ ((S[(r3 >> 16) & 255] & 255) << 16) ^ ((sbyte)S[(t0 >> 24) & 255] << 24)) ^ KW[r][1];
			r2 = Mcol((S[t2 & 255] & 255) ^ ((S[(r3 >> 8) & 255] & 255) << 8) ^ ((S[(t0 >> 16) & 255] & 255) << 16) ^ ((sbyte)S[(t1 >> 24) & 255] << 24)) ^ KW[r][2];
			r3 = Mcol((S[r3 & 255] & 255) ^ ((S[(t0 >> 8) & 255] & 255) << 8) ^ ((S[(t1 >> 16) & 255] & 255) << 16) ^ ((sbyte)S[(t2 >> 24) & 255] << 24)) ^ KW[r++][3];
			t0 = Mcol((S[r0 & 255] & 255) ^ ((S[(r1 >> 8) & 255] & 255) << 8) ^ ((S[(r2 >> 16) & 255] & 255) << 16) ^ ((sbyte)S[(r3 >> 24) & 255] << 24)) ^ KW[r][0];
			t1 = Mcol((S[r1 & 255] & 255) ^ ((S[(r2 >> 8) & 255] & 255) << 8) ^ ((S[(r3 >> 16) & 255] & 255) << 16) ^ ((sbyte)S[(r0 >> 24) & 255] << 24)) ^ KW[r][1];
			t2 = Mcol((S[r2 & 255] & 255) ^ ((S[(r3 >> 8) & 255] & 255) << 8) ^ ((S[(r0 >> 16) & 255] & 255) << 16) ^ ((sbyte)S[(r1 >> 24) & 255] << 24)) ^ KW[r][2];
			r3 = Mcol((S[r3 & 255] & 255) ^ ((S[(r0 >> 8) & 255] & 255) << 8) ^ ((S[(r1 >> 16) & 255] & 255) << 16) ^ ((sbyte)S[(r2 >> 24) & 255] << 24)) ^ KW[r++][3];
		}
		r0 = Mcol((S[t0 & 255] & 255) ^ ((S[(t1 >> 8) & 255] & 255) << 8) ^ ((S[(t2 >> 16) & 255] & 255) << 16) ^ ((sbyte)S[(r3 >> 24) & 255] << 24)) ^ KW[r][0];
		r1 = Mcol((S[t1 & 255] & 255) ^ ((S[(t2 >> 8) & 255] & 255) << 8) ^ ((S[(r3 >> 16) & 255] & 255) << 16) ^ ((sbyte)S[(t0 >> 24) & 255] << 24)) ^ KW[r][1];
		r2 = Mcol((S[t2 & 255] & 255) ^ ((S[(r3 >> 8) & 255] & 255) << 8) ^ ((S[(t0 >> 16) & 255] & 255) << 16) ^ ((sbyte)S[(t1 >> 24) & 255] << 24)) ^ KW[r][2];
		r3 = Mcol((S[r3 & 255] & 255) ^ ((S[(t0 >> 8) & 255] & 255) << 8) ^ ((S[(t1 >> 16) & 255] & 255) << 16) ^ ((sbyte)S[(t2 >> 24) & 255] << 24)) ^ KW[r++][3];
		// the final round is a simple function of S
		C0 = (S[r0 & 255] & 255) ^ ((S[(r1 >> 8) & 255] & 255) << 8) ^ ((S[(r2 >> 16) & 255] & 255) << 16) ^ ((sbyte)S[(r3 >> 24) & 255] << 24) ^ KW[r][0];
		C1 = (S[r1 & 255] & 255) ^ ((S[(r2 >> 8) & 255] & 255) << 8) ^ ((S[(r3 >> 16) & 255] & 255) << 16) ^ ((sbyte)S[(r0 >> 24) & 255] << 24) ^ KW[r][1];
		C2 = (S[r2 & 255] & 255) ^ ((S[(r3 >> 8) & 255] & 255) << 8) ^ ((S[(r0 >> 16) & 255] & 255) << 16) ^ ((sbyte)S[(r1 >> 24) & 255] << 24) ^ KW[r][2];
		C3 = (S[r3 & 255] & 255) ^ ((S[(r0 >> 8) & 255] & 255) << 8) ^ ((S[(r1 >> 16) & 255] & 255) << 16) ^ ((sbyte)S[(r2 >> 24) & 255] << 24) ^ KW[r][3];
		Pack.IntToLittleEndian(C0, @out, outOff + 0);
		Pack.IntToLittleEndian(C1, @out, outOff + 4);
		Pack.IntToLittleEndian(C2, @out, outOff + 8);
		Pack.IntToLittleEndian(C3, @out, outOff + 12);
	}

	private void DecryptBlock(byte[] @in, int inOff, byte[] @out, int outOff, int[][] KW) {
		int C0 = Pack.LittleEndianToInt(@in, inOff + 0);
		int C1 = Pack.LittleEndianToInt(@in, inOff + 4);
		int C2 = Pack.LittleEndianToInt(@in, inOff + 8);
		int C3 = Pack.LittleEndianToInt(@in, inOff + 12);
		int t0 = C0 ^ KW[ROUNDS][0];
		int t1 = C1 ^ KW[ROUNDS][1];
		int t2 = C2 ^ KW[ROUNDS][2];
		int r = ROUNDS - 1;
		int r0;
		int r1;
		int r2;
		int r3 = C3 ^ KW[ROUNDS][3];
		while (r > 1) {
			r0 = Inv_mcol((Si[t0 & 255] & 255) ^ ((Si[(r3 >> 8) & 255] & 255) << 8) ^ ((Si[(t2 >> 16) & 255] & 255) << 16) ^ ((sbyte)Si[(t1 >> 24) & 255] << 24)) ^ KW[r][0];
			r1 = Inv_mcol((Si[t1 & 255] & 255) ^ ((Si[(t0 >> 8) & 255] & 255) << 8) ^ ((Si[(r3 >> 16) & 255] & 255) << 16) ^ ((sbyte)Si[(t2 >> 24) & 255] << 24)) ^ KW[r][1];
			r2 = Inv_mcol((Si[t2 & 255] & 255) ^ ((Si[(t1 >> 8) & 255] & 255) << 8) ^ ((Si[(t0 >> 16) & 255] & 255) << 16) ^ ((sbyte)Si[(r3 >> 24) & 255] << 24)) ^ KW[r][2];
			r3 = Inv_mcol((Si[r3 & 255] & 255) ^ ((Si[(t2 >> 8) & 255] & 255) << 8) ^ ((Si[(t1 >> 16) & 255] & 255) << 16) ^ ((sbyte)Si[(t0 >> 24) & 255] << 24)) ^ KW[r--][3];
			t0 = Inv_mcol((Si[r0 & 255] & 255) ^ ((Si[(r3 >> 8) & 255] & 255) << 8) ^ ((Si[(r2 >> 16) & 255] & 255) << 16) ^ ((sbyte)Si[(r1 >> 24) & 255] << 24)) ^ KW[r][0];
			t1 = Inv_mcol((Si[r1 & 255] & 255) ^ ((Si[(r0 >> 8) & 255] & 255) << 8) ^ ((Si[(r3 >> 16) & 255] & 255) << 16) ^ ((sbyte)Si[(r2 >> 24) & 255] << 24)) ^ KW[r][1];
			t2 = Inv_mcol((Si[r2 & 255] & 255) ^ ((Si[(r1 >> 8) & 255] & 255) << 8) ^ ((Si[(r0 >> 16) & 255] & 255) << 16) ^ ((sbyte)Si[(r3 >> 24) & 255] << 24)) ^ KW[r][2];
			r3 = Inv_mcol((Si[r3 & 255] & 255) ^ ((Si[(r2 >> 8) & 255] & 255) << 8) ^ ((Si[(r1 >> 16) & 255] & 255) << 16) ^ ((sbyte)Si[(r0 >> 24) & 255] << 24)) ^ KW[r--][3];
		}
		r0 = Inv_mcol((Si[t0 & 255] & 255) ^ ((Si[(r3 >> 8) & 255] & 255) << 8) ^ ((Si[(t2 >> 16) & 255] & 255) << 16) ^ ((sbyte)Si[(t1 >> 24) & 255] << 24)) ^ KW[r][0];
		r1 = Inv_mcol((Si[t1 & 255] & 255) ^ ((Si[(t0 >> 8) & 255] & 255) << 8) ^ ((Si[(r3 >> 16) & 255] & 255) << 16) ^ ((sbyte)Si[(t2 >> 24) & 255] << 24)) ^ KW[r][1];
		r2 = Inv_mcol((Si[t2 & 255] & 255) ^ ((Si[(t1 >> 8) & 255] & 255) << 8) ^ ((Si[(t0 >> 16) & 255] & 255) << 16) ^ ((sbyte)Si[(r3 >> 24) & 255] << 24)) ^ KW[r][2];
		r3 = Inv_mcol((Si[r3 & 255] & 255) ^ ((Si[(t2 >> 8) & 255] & 255) << 8) ^ ((Si[(t1 >> 16) & 255] & 255) << 16) ^ ((sbyte)Si[(t0 >> 24) & 255] << 24)) ^ KW[r][3];
		// the final round's table is a simple function of Si
		C0 = (Si[r0 & 255] & 255) ^ ((Si[(r3 >> 8) & 255] & 255) << 8) ^ ((Si[(r2 >> 16) & 255] & 255) << 16) ^ ((sbyte)Si[(r1 >> 24) & 255] << 24) ^ KW[0][0];
		C1 = (Si[r1 & 255] & 255) ^ ((Si[(r0 >> 8) & 255] & 255) << 8) ^ ((Si[(r3 >> 16) & 255] & 255) << 16) ^ ((sbyte)Si[(r2 >> 24) & 255] << 24) ^ KW[0][1];
		C2 = (Si[r2 & 255] & 255) ^ ((Si[(r1 >> 8) & 255] & 255) << 8) ^ ((Si[(r0 >> 16) & 255] & 255) << 16) ^ ((sbyte)Si[(r3 >> 24) & 255] << 24) ^ KW[0][2];
		C3 = (Si[r3 & 255] & 255) ^ ((Si[(r2 >> 8) & 255] & 255) << 8) ^ ((Si[(r1 >> 16) & 255] & 255) << 16) ^ ((sbyte)Si[(r0 >> 24) & 255] << 24) ^ KW[0][3];
		Pack.IntToLittleEndian(C0, @out, outOff + 0);
		Pack.IntToLittleEndian(C1, @out, outOff + 4);
		Pack.IntToLittleEndian(C2, @out, outOff + 8);
		Pack.IntToLittleEndian(C3, @out, outOff + 12);
	}

	private int BitsOfSecurity() {
		if (WorkingKey == null) {
			return 256;
		}
		return (WorkingKey.Length - 7) << 5;
	}
}
