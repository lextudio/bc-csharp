namespace Org.BouncyCastle.Crypto.Hash2curve;

using Org.BouncyCastle.Sharpen;

/// <summary>The MessageExpansion interface defines a contract for expanding a message.</summary>
public partial interface IMessageExpansion {
	/// <summary>Expands the given message to match the specified length in bytes.</summary>
	/// <param name="msg">the original message to be expanded</param>
	/// <param name="dst">domain separation tag</param>
	/// <param name="lenInBytes">the desired length of the expanded message in bytes</param>
	/// <returns>the expanded message as a byte array</returns>
	byte[] ExpandMessage(byte[] msg, byte[] dst, int lenInBytes);
}

public sealed class IMessageExpansionLambda(System.Func<byte[], byte[], int, byte[]> body) : IMessageExpansion {
	public byte[] ExpandMessage(byte[] a0, byte[] a1, int a2) {
		return body(a0, a1, a2);
	}
}
