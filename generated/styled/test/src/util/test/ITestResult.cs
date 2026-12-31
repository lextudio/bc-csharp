using System;

namespace Org.BouncyCastle.Utilities.Test
{
    public interface ITestResult
    {
        bool IsSuccessful { get; }

        Exception Exception { get; }

        string ToString();
    }
}
