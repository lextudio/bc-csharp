using System;
using System.IO;

using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Date;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    partial class PgpLiteralDataGenerator
    {

        /// <summary>
        /// <p>
        /// Open a literal data packet for the passed in <c>FileInfo</c> object, returning
        /// an output stream for saving the file contents.
        /// </p>
        /// <p>
        /// The stream created can be closed off by either calling Close()
        /// on the stream or Close() on the generator. Closing the returned
        /// stream does not close off the Stream parameter <c>outStr</c>.
        /// </p>
        /// </summary>
        /// <param name="outStr">The stream we want the packet in.</param>
        /// <param name="format">The format we are using.</param>
        /// <param name="file">The <c>FileInfo</c> object containg the packet details.</param>
        public Stream Open(Stream outStr, char format, FileInfo file) =>
            Open(outStr, format, file.Name, file.Length, file.LastWriteTime);
    }
}
