namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Interface for Memoable objects. Memoable objects allow the taking of a snapshot of their internal state
/// via the copy() method and then resetting the object back to that state later using the reset() method.
/// </summary>
public partial interface IMemoable {
	/// <summary>Produce a copy of this object with its configuration and in its current state.</summary>
	/// <remarks>
	/// The returned object may be used simply to store the state, or may be used as a similar object
	/// starting from the copied state.
	/// </remarks>
	IMemoable Copy();

	/// <summary>Restore a copied object state into this object.</summary>
	/// <param name="other">
	/// an object originally <see cref="IMemoable.Copy">copied</see> from an object of the same type as this instance.
	/// </param>
	/// <exception cref="MemoableResetException">if the other parameter is in some other way invalid.</exception>
	/// <remarks>
	/// <para>
	/// Implementations of this method should try to avoid or minimise memory allocation to perform the reset.</para><para>Throws <c>ClassCastException</c> if the provided object is not of the correct type.</para>
	/// </remarks>
	void Reset(IMemoable other);
}
