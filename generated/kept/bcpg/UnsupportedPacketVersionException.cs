using System;
using System.Runtime.Serialization;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg
{
    partial class UnsupportedPacketVersionException
    {
        /// <summary>Create a new <see cref="UnsupportedPacketVersionException"/>.</summary>
        public UnsupportedPacketVersionException()
            : base()
        {
        }

        /// <summary>Create a new <see cref="UnsupportedPacketVersionException"/>.</summary>
        /// <param name="message">The message.</param>
        /// <param name="innerException">The inner exception.</param>
        public UnsupportedPacketVersionException(string message, Exception innerException)
            : base(message, innerException)
        {
        }
    }
}
