namespace Org.BouncyCastle.Crypto.Signers.Xmss;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Bytes = Org.BouncyCastle.Utilities.Bytes;

/// <summary>Binary tree node.</summary>
internal sealed partial class XmssNode {
	private readonly int height;

	private readonly byte[] value;

	public XmssNode(int height, byte[] value) {
		this.height = height;
		this.value = value;
	}

	public int GetHeight() {
		return height;
	}

	public byte[] GetValue() {
		return Arrays.Clone(value);
	}

	/// <summary>
	/// Write this node's value into <c>out</c> at <c>position</c>. The signature encoders only
	/// read it, so writing it straight into the buffer they are filling - rather than through the
	/// defensive copy <see cref="XmssNode.GetValue"/> makes - saves a clone per node of every authentication
	/// path encoded, and lets nothing escape either.
	/// </summary>
	internal void EncodeTo(byte[] @out, int position) {
		JavaSystem.Arraycopy(value, 0, @out, position, value.Length);
	}

	/// <summary>
	/// The length of this node's value, for a caller that needs it before writing the value out and
	/// would otherwise take <see cref="XmssNode.GetValue"/>'s defensive copy just to ask.
	/// </summary>
	internal int GetValueLength() {
		return value.Length;
	}

	/// <summary>Whether this node's value is exactly <c>length</c> bytes.</summary>
	/// <remarks>
	/// <para>
	/// BDS.validate() asks this of every node a state holds, and asks it here rather than through
	/// <c>getValueLength()</c> because such a state can have arrived by Java deserialization,
	/// which writes an object's fields directly and so can leave this value null where none of the
	/// calls to the constructor above can - every one of them passes an array it has just built.
	/// Reporting such a node rather than dereferencing it is that method's job.
	/// </para><para>
	/// It asked through <see cref="XmssNode.GetValue"/> before, which answers the same question by cloning the
	/// whole value to look at its length: a 32-byte array per node of every state validated at the
	/// SHA-256 parameter sets, which is per node of every private key decoded.</para>
	/// </remarks>
	internal bool HasValueLength(int length) {
		return value != null && value.Length == length;
	}

	/// <summary>
	/// Write this node's value to <c>out</c>. The BDS state codec only reads it, so writing it
	/// straight to the stream - rather than through the defensive copy <see cref="XmssNode.GetValue"/> makes -
	/// saves a clone per node of every state encoded, and lets nothing escape either.
	/// </summary>
	internal void EncodeTo(OutputStream @out) {
		@out.Write(value, 0, value.Length);
	}

	/// <summary>
	/// XOR <c>length</c> bytes of this node's value into <c>out</c> at <c>position</c>, over the
	/// bitmask the caller has already put there. randomizeHash() masks a pair of nodes into one
	/// 2n-byte buffer this way and only reads them to do it, so masking straight from the value -
	/// rather than through the defensive copy <see cref="XmssNode.GetValue"/> makes - saves two clones per
	/// interior node of every tree walked, and lets nothing escape either.
	/// </summary>
	/// <remarks>
	/// <para>
	/// The bitmask is read out of the destination rather than from an array of its own because
	/// that is where randomizeHash produces it, PRF having written it straight there; the form this
	/// replaces held the two apart, xor'ing the value against a separate bitmask into a third
	/// array, and had no other caller to keep it for.
	/// </para><para>
	/// The length is the caller's n rather than this value's own, so a node that is somehow not n
	/// bytes still fails here the way it did when randomizeHash passed n to Bytes.xor itself,
	/// instead of masking fewer bytes and leaving the rest of the buffer holding the raw bitmask.</para>
	/// </remarks>
	internal void MaskInto(int length, byte[] @out, int position) {
		Bytes.XorTo(length, value, 0, @out, position);
	}

	/// <summary>
	/// This node's own value, one height further up the tree. Every caller computes this from a
	/// node it is about to discard, so reusing the value directly - rather than round-tripping it
	/// through the defensive copy <see cref="XmssNode.GetValue"/> - avoids a clone nothing needs.
	/// </summary>
	internal XmssNode IncrementHeight() {
		return new XmssNode(height + 1, value);
	}
}
