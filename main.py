from agents.code_review_agent.code_review_agent import CodeReviewAgent
from dotenv import load_dotenv

load_dotenv()
async def main():
    print("Hello from main!")
    await CodeReviewAgent.start()

if __name__ == "__main__":
    import asyncio
    asyncio.run(main())
