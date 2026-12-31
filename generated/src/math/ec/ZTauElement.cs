namespace Org.BouncyCastle.Math.EC;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>
/// Class representing an element of <c>Z[&amp;tau;]</c>. Let
/// <c>&amp;lambda;</c> be an element of <c>Z[&amp;tau;]</c>. Then
/// <c>&amp;lambda;</c> is given as <c>&amp;lambda; = u + v&amp;tau;</c>. The
/// components <c>u</c> and <c>v</c> may be used directly, there
/// are no accessor methods.
/// Immutable class.
/// </summary>
internal partial class ZTauElement {
	/// <summary>The &quot;real&quot; part of <c>&amp;lambda;</c>.</summary>
	public readonly BigInteger u;

	/// <summary>The &quot;<c>&amp;tau;</c>-adic&quot; part of <c>&amp;lambda;</c>.</summary>
	public readonly BigInteger v;

	/// <summary>
	/// Constructor for an element <c>&amp;lambda;</c> of
	/// <c>Z[&amp;tau;]</c>.
	/// </summary>
	/// <param name="u">The &quot;real&quot; part of <c>&amp;lambda;</c>.</param>
	/// <param name="v">
	/// The &quot;<c>&amp;tau;</c>-adic&quot; part of
	/// <c>&amp;lambda;</c>.
	/// </param>
	public ZTauElement(BigInteger u, BigInteger v) {
		this.u = u;
		this.v = v;
	}
}
