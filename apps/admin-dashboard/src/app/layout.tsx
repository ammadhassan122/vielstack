import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'MirageShield | Security Operations Dashboard',
  description: 'Live deception telemetry, behavioral anomaly monitoring, and self-learning rule drafts',
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-slate-950 text-slate-100 antialiased">
        {children}
      </body>
    </html>
  );
}
