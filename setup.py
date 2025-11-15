from setuptools import setup, find_packages

setup(
    name="sqot",
    version="1.0.0",
    description="Security Quality Operations Tool - Vulnerability Scanner, SBOM/HBOM Generator, and Crypto Agility Analyzer",
    author="CYBERSQRP",
    packages=find_packages(),
    install_requires=[
        "requests>=2.31.0",
        "pyyaml>=6.0",
        "click>=8.1.0",
        "rich>=13.7.0",
        "tabulate>=0.9.0",
        "cyclonedx-python-lib>=5.0.0",
        "packageurl-python>=0.11.0",
        "packaging>=23.0",
        "defusedxml>=0.7.1",
        "cryptography>=41.0.0",
    ],
    entry_points={
        "console_scripts": [
            "sqot=sqot.cli:main",
        ],
    },
    python_requires=">=3.8",
)
