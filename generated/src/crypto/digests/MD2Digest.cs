namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;

/// <summary>
/// implementation of MD2
/// as outlined in RFC1319 by B.Kaliski from RSA Laboratories April 1992
/// </summary>
public partial class MD2Digest : IExtendedDigest, IMemoable {
	private const int DIGEST_LENGTH = 16;

	private readonly CryptoServicePurpose purpose;

	/* X buffer */
	private byte[] X = new byte[48];

	private int xOff;

	/* M buffer */
	private byte[] M = new byte[16];

	private int mOff;

	/* check sum */
	private byte[] C = new byte[16];

	private int COff;

	public MD2Digest() : this(CryptoServicePurpose.Any) {
	}

	public MD2Digest(CryptoServicePurpose purpose) {
		this.purpose = purpose;
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, DIGEST_LENGTH * 4, purpose));
		Reset();
	}

	public MD2Digest(MD2Digest t) {
		this.purpose = t.purpose;
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, DIGEST_LENGTH * 4, purpose));
		CopyIn(t);
	}

	private void CopyIn(MD2Digest t) {
		JavaSystem.Arraycopy(t.X, 0, X, 0, t.X.Length);
		xOff = t.xOff;
		JavaSystem.Arraycopy(t.M, 0, M, 0, t.M.Length);
		mOff = t.mOff;
		JavaSystem.Arraycopy(t.C, 0, C, 0, t.C.Length);
		COff = t.COff;
	}

	/// <summary>return the algorithm name</summary>
	/// <returns>the algorithm name</returns>
	public virtual string AlgorithmName {
		get {
			return "MD2";
		}
	}

	/// <summary>return the size, in bytes, of the digest produced by this message digest.</summary>
	/// <returns>the size, in bytes, of the digest produced by this message digest.</returns>
	public virtual int GetDigestSize() {
		return DIGEST_LENGTH;
	}

	/// <summary>
	/// close the digest, producing the final digest value. The doFinal
	/// call leaves the digest reset.
	/// </summary>
	/// <param name="out">the array the digest is to be copied into.</param>
	/// <param name="outOff">the offset into the out array the digest is to start at.</param>
	public virtual int DoFinal(byte[] @out, int outOff) {
		// add padding
		byte paddingByte = (byte)(M.Length - mOff);
		for (int i = mOff; i < M.Length; i++) {
			M[i] = paddingByte;
		}
		//do final check sum
		ProcessCheckSum(M);
		// do final block process
		ProcessBlock(M);
		ProcessBlock(C);
		JavaSystem.Arraycopy(X, xOff, @out, outOff, 16);
		Reset();
		return DIGEST_LENGTH;
	}

	/// <summary>reset the digest back to it's initial state.</summary>
	public virtual void Reset() {
		xOff = 0;
		for (int i = 0; i != X.Length; i++) {
			X[i] = 0;
		}
		mOff = 0;
		for (int i = 0; i != M.Length; i++) {
			M[i] = 0;
		}
		COff = 0;
		for (int i = 0; i != C.Length; i++) {
			C[i] = 0;
		}
	}

	/// <summary>update the message digest with a single byte.</summary>
	/// <param name="in">the input byte to be entered.</param>
	public virtual void Update(byte @in) {
		M[mOff++] = @in;
		if (mOff == 16) {
			ProcessCheckSum(M);
			ProcessBlock(M);
			mOff = 0;
		}
	}

	/// <summary>update the message digest with a block of bytes.</summary>
	/// <param name="in">the byte array containing the data.</param>
	/// <param name="inOff">the offset into the byte array where the data starts.</param>
	/// <param name="len">the length of the data.</param>
	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		//
		// fill the current word
		//
		while ((mOff != 0) && (len > 0)) {
			Update(@in[inOff]);
			inOff++;
			len--;
		}
		//
		// process whole words.
		//
		while (len >= 16) {
			JavaSystem.Arraycopy(@in, inOff, M, 0, 16);
			ProcessCheckSum(M);
			ProcessBlock(M);
			len -= 16;
			inOff += 16;
		}
		//
		// load in the remainder.
		//
		while (len > 0) {
			Update(@in[inOff]);
			inOff++;
			len--;
		}
	}

	protected virtual void ProcessCheckSum(byte[] m) {
		int L = (sbyte)C[15];
		for (int i = 0; i < 16; i++) {
			C[i] ^= S[((sbyte)m[i] ^ L) & 0xff];
			L = (sbyte)C[i];
		}
	}

	protected virtual void ProcessBlock(byte[] m) {
		for (int i = 0; i < 16; i++) {
			X[i + 16] = m[i];
			X[i + 32] = (byte)((sbyte)m[i] ^ (sbyte)X[i]);
		}
		// encrypt block
		int t = 0;
		for (int j = 0; j < 18; j++) {
			for (int k = 0; k < 48; k++) {
				t = (sbyte)(X[k] ^= S[t]);
				t = t & 0xff;
			}
			t = (t + j) % 256;
		}
	}

	// 256-byte random permutation constructed from the digits of PI
	private static readonly byte[] S = new byte[] { unchecked((byte)(41)), unchecked((byte)(46)), unchecked((byte)(67)), unchecked((byte)(201)), unchecked((byte)(162)), unchecked((byte)(216)), unchecked((byte)(124)), unchecked((byte)(1)), unchecked((byte)(61)), unchecked((byte)(54)), unchecked((byte)(84)), unchecked((byte)(161)), unchecked((byte)(236)), unchecked((byte)(240)), unchecked((byte)(6)), unchecked((byte)(19)), unchecked((byte)(98)), unchecked((byte)(167)), unchecked((byte)(5)), unchecked((byte)(243)), unchecked((byte)(192)), unchecked((byte)(199)), unchecked((byte)(115)), unchecked((byte)(140)), unchecked((byte)(152)), unchecked((byte)(147)), unchecked((byte)(43)), unchecked((byte)(217)), unchecked((byte)(188)), unchecked((byte)(76)), unchecked((byte)(130)), unchecked((byte)(202)), unchecked((byte)(30)), unchecked((byte)(155)), unchecked((byte)(87)), unchecked((byte)(60)), unchecked((byte)(253)), unchecked((byte)(212)), unchecked((byte)(224)), unchecked((byte)(22)), unchecked((byte)(103)), unchecked((byte)(66)), unchecked((byte)(111)), unchecked((byte)(24)), unchecked((byte)(138)), unchecked((byte)(23)), unchecked((byte)(229)), unchecked((byte)(18)), unchecked((byte)(190)), unchecked((byte)(78)), unchecked((byte)(196)), unchecked((byte)(214)), unchecked((byte)(218)), unchecked((byte)(158)), unchecked((byte)(222)), unchecked((byte)(73)), unchecked((byte)(160)), unchecked((byte)(251)), unchecked((byte)(245)), unchecked((byte)(142)), unchecked((byte)(187)), unchecked((byte)(47)), unchecked((byte)(238)), unchecked((byte)(122)), unchecked((byte)(169)), unchecked((byte)(104)), unchecked((byte)(121)), unchecked((byte)(145)), unchecked((byte)(21)), unchecked((byte)(178)), unchecked((byte)(7)), unchecked((byte)(63)), unchecked((byte)(148)), unchecked((byte)(194)), unchecked((byte)(16)), unchecked((byte)(137)), unchecked((byte)(11)), unchecked((byte)(34)), unchecked((byte)(95)), unchecked((byte)(33)), unchecked((byte)(128)), unchecked((byte)(127)), unchecked((byte)(93)), unchecked((byte)(154)), unchecked((byte)(90)), unchecked((byte)(144)), unchecked((byte)(50)), unchecked((byte)(39)), unchecked((byte)(53)), unchecked((byte)(62)), unchecked((byte)(204)), unchecked((byte)(231)), unchecked((byte)(191)), unchecked((byte)(247)), unchecked((byte)(151)), unchecked((byte)(3)), unchecked((byte)(255)), unchecked((byte)(25)), unchecked((byte)(48)), unchecked((byte)(179)), unchecked((byte)(72)), unchecked((byte)(165)), unchecked((byte)(181)), unchecked((byte)(209)), unchecked((byte)(215)), unchecked((byte)(94)), unchecked((byte)(146)), unchecked((byte)(42)), unchecked((byte)(172)), unchecked((byte)(86)), unchecked((byte)(170)), unchecked((byte)(198)), unchecked((byte)(79)), unchecked((byte)(184)), unchecked((byte)(56)), unchecked((byte)(210)), unchecked((byte)(150)), unchecked((byte)(164)), unchecked((byte)(125)), unchecked((byte)(182)), unchecked((byte)(118)), unchecked((byte)(252)), unchecked((byte)(107)), unchecked((byte)(226)), unchecked((byte)(156)), unchecked((byte)(116)), unchecked((byte)(4)), unchecked((byte)(241)), unchecked((byte)(69)), unchecked((byte)(157)), unchecked((byte)(112)), unchecked((byte)(89)), unchecked((byte)(100)), unchecked((byte)(113)), unchecked((byte)(135)), unchecked((byte)(32)), unchecked((byte)(134)), unchecked((byte)(91)), unchecked((byte)(207)), unchecked((byte)(101)), unchecked((byte)(230)), unchecked((byte)(45)), unchecked((byte)(168)), unchecked((byte)(2)), unchecked((byte)(27)), unchecked((byte)(96)), unchecked((byte)(37)), unchecked((byte)(173)), unchecked((byte)(174)), unchecked((byte)(176)), unchecked((byte)(185)), unchecked((byte)(246)), unchecked((byte)(28)), unchecked((byte)(70)), unchecked((byte)(97)), unchecked((byte)(105)), unchecked((byte)(52)), unchecked((byte)(64)), unchecked((byte)(126)), unchecked((byte)(15)), unchecked((byte)(85)), unchecked((byte)(71)), unchecked((byte)(163)), unchecked((byte)(35)), unchecked((byte)(221)), unchecked((byte)(81)), unchecked((byte)(175)), unchecked((byte)(58)), unchecked((byte)(195)), unchecked((byte)(92)), unchecked((byte)(249)), unchecked((byte)(206)), unchecked((byte)(186)), unchecked((byte)(197)), unchecked((byte)(234)), unchecked((byte)(38)), unchecked((byte)(44)), unchecked((byte)(83)), unchecked((byte)(13)), unchecked((byte)(110)), unchecked((byte)(133)), unchecked((byte)(40)), unchecked((byte)(132)), 9, unchecked((byte)(211)), unchecked((byte)(223)), unchecked((byte)(205)), unchecked((byte)(244)), unchecked((byte)(65)), unchecked((byte)(129)), unchecked((byte)(77)), unchecked((byte)(82)), unchecked((byte)(106)), unchecked((byte)(220)), unchecked((byte)(55)), unchecked((byte)(200)), unchecked((byte)(108)), unchecked((byte)(193)), unchecked((byte)(171)), unchecked((byte)(250)), unchecked((byte)(36)), unchecked((byte)(225)), unchecked((byte)(123)), unchecked((byte)(8)), unchecked((byte)(12)), unchecked((byte)(189)), unchecked((byte)(177)), unchecked((byte)(74)), unchecked((byte)(120)), unchecked((byte)(136)), unchecked((byte)(149)), unchecked((byte)(139)), unchecked((byte)(227)), unchecked((byte)(99)), unchecked((byte)(232)), unchecked((byte)(109)), unchecked((byte)(233)), unchecked((byte)(203)), unchecked((byte)(213)), unchecked((byte)(254)), unchecked((byte)(59)), unchecked((byte)(0)), unchecked((byte)(29)), unchecked((byte)(57)), unchecked((byte)(242)), unchecked((byte)(239)), unchecked((byte)(183)), unchecked((byte)(14)), unchecked((byte)(102)), unchecked((byte)(88)), unchecked((byte)(208)), unchecked((byte)(228)), unchecked((byte)(166)), unchecked((byte)(119)), unchecked((byte)(114)), unchecked((byte)(248)), unchecked((byte)(235)), unchecked((byte)(117)), unchecked((byte)(75)), unchecked((byte)(10)), unchecked((byte)(49)), unchecked((byte)(68)), unchecked((byte)(80)), unchecked((byte)(180)), unchecked((byte)(143)), unchecked((byte)(237)), unchecked((byte)(31)), unchecked((byte)(26)), unchecked((byte)(219)), unchecked((byte)(153)), unchecked((byte)(141)), unchecked((byte)(51)), unchecked((byte)(159)), unchecked((byte)(17)), unchecked((byte)(131)), unchecked((byte)(20)) };

	public virtual int ByteLength {
		get {
			return 16;
		}
	}

	public virtual IMemoable Copy() {
		return new MD2Digest(this);
	}

	public virtual void Reset(IMemoable other) {
		MD2Digest d = (MD2Digest)other;
		CopyIn(d);
	}
}
