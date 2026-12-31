namespace Org.BouncyCastle.Crypto.Prng;

using Org.BouncyCastle.Sharpen;

/// <summary>A thread based seed generator - one source of randomness.</summary>
/// <remarks>Based on an idea from Marcus Lippert.</remarks>
public partial class ThreadedSeedGenerator {
	internal partial class SeedGenerator : Runnable {
		internal volatile int counter = 0;

		internal volatile bool stop = false;

		public virtual void Run() {
			while (!this.stop) {
				this.counter++;
			}
		}

		internal virtual byte[] GenerateSeed(int numbytes, bool fast) {
			Thread t = new Thread(this);
			byte[] result = new byte[numbytes];
			this.counter = 0;
			this.stop = false;
			int last = 0;
			int end;
			t.Start();
			if (fast) {
				end = numbytes;
			}
			else {
				end = numbytes * 8;
			}
			for (int i = 0; i < end; i++) {
				while (this.counter == last) {
					try {
						Thread.Sleep(1);
					}
					catch (System.Threading.ThreadInterruptedException e) {
						// ignore
					}
				}
				last = this.counter;
				if (fast) {
					result[i] = (byte)(last & 0xff);
				}
				else {
					int bytepos = i / 8;
					result[bytepos] = (byte)(((sbyte)result[bytepos] << 1) | (last & 1));
				}
			}
			stop = true;
			return result;
		}
	}

	/// <summary>Generate seed bytes. Set fast to false for best quality.</summary>
	/// <param name="numBytes">the number of bytes to generate</param>
	/// <param name="fast">true if fast mode should be used</param>
	/// <remarks>
	/// If fast is set to true, the code should be round about 8 times faster when
	/// generating a long sequence of random bytes. 20 bytes of random values using
	/// the fast mode take less than half a second on a Nokia e70. If fast is set to false,
	/// it takes round about 2500 ms.
	/// </remarks>
	public virtual byte[] GenerateSeed(int numBytes, bool fast) {
		ThreadedSeedGenerator.SeedGenerator gen = new ThreadedSeedGenerator.SeedGenerator();
		return gen.GenerateSeed(numBytes, fast);
	}
}
