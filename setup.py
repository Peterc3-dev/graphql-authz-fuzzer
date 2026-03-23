from setuptools import setup, find_packages

with open("README.md", encoding="utf-8") as f:
    long_description = f.read()

setup(
    name="gql-authz-fuzzer",
    version="0.1.0",
    description="Automated GraphQL mutation authorization testing",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="stretchedraz",
    url="https://github.com/stretchedraz/graphql-authz-fuzzer",
    packages=find_packages(),
    python_requires=">=3.8",
    install_requires=[],  # stdlib only — no dependencies
    entry_points={
        "console_scripts": [
            "gql-authz-fuzz=gql_authz_fuzzer.cli:main",
        ],
    },
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
    keywords="graphql security authorization fuzzer pentest bug-bounty",
)
