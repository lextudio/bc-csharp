namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

internal partial class Timeout {
	private long m_durationMillis;

	private long m_startMillis;

	internal Timeout(long durationMillis) : this(durationMillis, JavaSystem.CurrentTimeMillis()) {
	}

	internal Timeout(long durationMillis, long currentTimeMillis) {
		this.m_durationMillis = JavaMath.Max(0, durationMillis);
		this.m_startMillis = JavaMath.Max(0, currentTimeMillis);
	}

	internal virtual long RemainingMillis(long currentTimeMillis) {
		lock (this) {
			// If clock jumped backwards, reset start time
			if (m_startMillis > currentTimeMillis) {
				m_startMillis = currentTimeMillis;
				return m_durationMillis;
			}
			long elapsed = currentTimeMillis - m_startMillis;
			long remaining = m_durationMillis - elapsed;
			// Once timeout reached, lock it in
			if (remaining <= 0) {
				m_durationMillis = 0L;
				return 0L;
			}
			return remaining;
		}
	}

	internal static int ConstrainWaitMillis(int waitMillis, Timeout timeout, long currentTimeMillis) {
		if (waitMillis < 0) {
			return -1;
		}
		int timeoutMillis = GetWaitMillis(timeout, currentTimeMillis);
		if (timeoutMillis < 0) {
			return -1;
		}
		if (waitMillis == 0) {
			return timeoutMillis;
		}
		if (timeoutMillis == 0) {
			return waitMillis;
		}
		return JavaMath.Min(waitMillis, timeoutMillis);
	}

	internal static Timeout ForWaitMillis(int waitMillis, long currentTimeMillis) {
		if (waitMillis < 0) {
			throw new System.ArgumentException("'waitMillis' cannot be negative");
		}
		if (waitMillis > 0) {
			return new Timeout(waitMillis, currentTimeMillis);
		}
		return null;
	}

	internal static int GetWaitMillis(Timeout timeout, long currentTimeMillis) {
		if (null == timeout) {
			return 0;
		}
		long remainingMillis = timeout.RemainingMillis(currentTimeMillis);
		if (remainingMillis < 1L) {
			return -1;
		}
		if (remainingMillis > Integer.MAX_VALUE) {
			return Integer.MAX_VALUE;
		}
		return (int)remainingMillis;
	}

	internal static bool HasExpired(Timeout timeout, long currentTimeMillis) {
		return null != timeout && timeout.RemainingMillis(currentTimeMillis) < 1L;
	}
}
