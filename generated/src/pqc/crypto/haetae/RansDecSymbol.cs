namespace Org.BouncyCastle.Pqc.Crypto.Haetae;

using Sharpen;

public partial class RansDecSymbol {
	public readonly int start;

	// Start of range
	public readonly int freq;

	// Symbol frequency
	public RansDecSymbol(int start, int freq) {
		this.start = start;
		this.freq = freq;
	}
}
