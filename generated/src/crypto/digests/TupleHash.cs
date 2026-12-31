namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using ISavableDigest = Org.BouncyCastle.Crypto.ISavableDigest;
using IXof = Org.BouncyCastle.Crypto.IXof;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>
/// TupleHash - a hash designed  to  simply  hash  a  tuple  of  input  strings,  any  or  all  of  which  may  be  empty  strings,
///  in  an  unambiguous way with an optional XOF mode.
/// </summary>
/// <remarks>
/// From NIST Special Publication 800-185 - SHA-3 Derived Functions:cSHAKE, KMAC, TupleHash and ParallelHash
/// </remarks>
public partial class TupleHash : IXof, ISavableDigest {
	private static readonly byte[] N_TUPLE_HASH = Strings.ToByteArray("TupleHash");

	private readonly CShakeDigest cshake;

	private int bitLength;

	private int outputLength;

	private bool firstOutput;

	/// <summary>Base constructor.</summary>
	/// <param name="bitLength">bit length of the underlying SHAKE function, 128 or 256.</param>
	/// <param name="S">the customization string - available for local use.</param>
	public TupleHash(int bitLength, byte[] S) : this(bitLength, S, bitLength * 2) {
	}

	public TupleHash(int bitLength, byte[] S, int outputSize) {
		this.cshake = new CShakeDigest(bitLength, N_TUPLE_HASH, S);
		this.bitLength = bitLength;
		this.outputLength = (outputSize + 7) / 8;
		Reset();
	}

	public TupleHash(TupleHash original) {
		this.cshake = new CShakeDigest(original.cshake);
		this.bitLength = original.bitLength;
		this.outputLength = original.outputLength;
		this.firstOutput = original.firstOutput;
	}

	public TupleHash(byte[] state) {
		this.cshake = new CShakeDigest(Arrays.CopyOfRange(state, 0, state.Length - 9));
		this.bitLength = Pack.BigEndianToInt(state, state.Length - 9);
		this.outputLength = Pack.BigEndianToInt(state, state.Length - 5);
		this.firstOutput = state[state.Length - 1] != 0;
	}

	private void CopyIn(TupleHash original) {
		this.cshake.Reset(original.cshake);
		this.bitLength = cshake.fixedOutputLength;
		this.outputLength = bitLength * 2 / 8;
		this.firstOutput = original.firstOutput;
	}

	public virtual string AlgorithmName {
		get {
			return "TupleHash" + cshake.AlgorithmName.Substring(6);
		}
	}

	public virtual int ByteLength {
		get {
			return cshake.ByteLength;
		}
	}

	public virtual int GetDigestSize() {
		return outputLength;
	}

	public virtual void Update(byte @in) {
		byte[] bytes = XofUtilities.Encode(@in);
		cshake.BlockUpdate(bytes, 0, bytes.Length);
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		byte[] bytes = XofUtilities.Encode(@in, inOff, len);
		cshake.BlockUpdate(bytes, 0, bytes.Length);
	}

	private void WrapUp(int outputSize) {
		byte[] encOut = XofUtilities.RightEncode(outputSize * 8L);
		cshake.BlockUpdate(encOut, 0, encOut.Length);
		firstOutput = false;
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		if (firstOutput) {
			WrapUp(GetDigestSize());
		}
		int rv = cshake.OutputFinal(@out, outOff, GetDigestSize());
		Reset();
		return rv;
	}

	/// <summary>Output the results of the final calculation for this digest to outLen number of bytes.</summary>
	/// <param name="out">output array to write the output bytes to.</param>
	/// <param name="outOff">offset to start writing the bytes at.</param>
	/// <param name="outLen">the number of output bytes requested.</param>
	/// <returns>the number of bytes written</returns>
	/// <remarks>
	/// The requested output length is the L parameter bound into the calculation, so the result is
	/// TupleHash(X, outLen * 8, S) as defined in NIST SP 800-185 section 5.3, rather than the first
	/// outLen bytes of the digest produced at this object's configured output size. Section 5.1
	/// requires this: "Changing any input to the function, including the requested output length,
	/// will almost certainly change the final output."
	/// </remarks>
	public virtual int OutputFinal(byte[] @out, int outOff, int outLen) {
		if (firstOutput) {
			WrapUp(outLen);
		}
		int rv = cshake.OutputFinal(@out, outOff, outLen);
		Reset();
		return rv;
	}

	public virtual int Output(byte[] @out, int outOff, int outLen) {
		if (firstOutput) {
			WrapUp(0);
		}
		return cshake.Output(@out, outOff, outLen);
	}

	public virtual void Reset() {
		cshake.Reset();
		firstOutput = true;
	}

	public virtual byte[] EncodedState {
		get {
			byte[] cshakeState = this.cshake.EncodedState;
			byte[] extraState = new byte[4 + 4 + 1];
			Pack.IntToBigEndian(this.bitLength, extraState, 0);
			Pack.IntToBigEndian(this.outputLength, extraState, 4);
			extraState[8] = this.firstOutput ? unchecked((byte)(1)) : unchecked((byte)(0));
			return Arrays.Concatenate(cshakeState, extraState);
		}
	}

	public virtual IMemoable Copy() {
		return new TupleHash(this);
	}

	public virtual void Reset(IMemoable other) {
		CopyIn((TupleHash)other);
	}
}
