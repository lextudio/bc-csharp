namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

public partial class ServerSrpParams {
	protected BigInteger N;

	protected BigInteger g;

	protected BigInteger B;

	protected byte[] s;

	public ServerSrpParams(BigInteger N, BigInteger g, byte[] s, BigInteger B) {
		this.N = N;
		this.g = g;
		this.s = Arrays.Clone(s);
		this.B = B;
	}

	public virtual BigInteger GetB() {
		return B;
	}

	public virtual BigInteger G {
		get {
			return g;
		}
	}

	public virtual BigInteger GetN() {
		return N;
	}

	public virtual byte[] S {
		get {
			return s;
		}
	}

	/// <summary>Encode this <see cref="ServerSrpParams"/> to an <c>OutputStream</c>.</summary>
	/// <param name="output">the <c>OutputStream</c> to encode to.</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		TlsSrpUtilities.WriteSrpParameter(N, output_);
		TlsSrpUtilities.WriteSrpParameter(g, output_);
		TlsUtilities.WriteOpaque8(s, output_);
		TlsSrpUtilities.WriteSrpParameter(B, output_);
	}

	/// <summary>Parse a <see cref="ServerSrpParams"/> from an <c>InputStream</c>.</summary>
	/// <param name="input">the <c>InputStream</c> to parse from.</param>
	/// <returns>a <see cref="ServerSrpParams"/> object.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static ServerSrpParams Parse(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		BigInteger N = TlsSrpUtilities.ReadSrpParameter(input_);
		BigInteger g = TlsSrpUtilities.ReadSrpParameter(input_);
		byte[] s = TlsUtilities.ReadOpaque8(input_, 1);
		BigInteger B = TlsSrpUtilities.ReadSrpParameter(input_);
		return new ServerSrpParams(N, g, s, B);
	}
}
